"""List what the published image holds. Prints names and counts, never values."""
import base64, collections, csv, glob, hashlib, io, json, os, re, tarfile, zipfile
B = "/tmp/w"
def blob(root, d): return open(f"{B}/{root}/blobs/{d.replace(':','/')}", "rb").read()
def walk(root):
    seen = {}
    def go(d):
        if d in seen: return
        m = json.loads(blob(root, d)); seen[d] = m
        for c in m.get("manifests", []): go(c["digest"])
    for e in json.load(open(f"{B}/{root}/index.json"))["manifests"]: go(e["digest"])
    return seen
base = {l["digest"] for m in walk("base").values() for l in m.get("layers", [])}
basediff = set()
for m in walk("base").values():
    if "config" in m:
        try: basediff |= set(json.loads(blob("base", m["config"]["digest"]))["rootfs"]["diff_ids"])
        except KeyError: pass
whl = zipfile.ZipFile(glob.glob(f"{B}/whl/*.whl")[0])
pypi = {n: hashlib.sha256(whl.read(n)).hexdigest() for n in whl.namelist()}
MAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}")
WORDS = [b"haaris", b"/home/claude", b"/home/user", b"/Users/", b"C:\\Users", b"bondhu", b"floracarbon", b"flora carbon", b"ghs_", b"ghp_", b"github_pat_", b"npm_", b"pypi-Ag", b"AKIA", b"BEGIN PRIVATE", b"BEGIN RSA", b"sk-ant-", b"x-access-token"]
SUS = re.compile(r"(^|/)(\.env|\.git($|/)|\.npmrc|\.pypirc|\.netrc|\.docker|\.ssh|\.aws|id_rsa|.*\.pem$|.*\.key$|.*\.sqlite|.*\.db$|.*\.log$|\.bash_history|.*history$|config\.json$|\.cache)")
def look(label, path, data, hits):
    low = data.lower()
    for w in WORDS:
        if w.lower() in low: hits[(label, w.decode())].append(path)
done = set(); n = 0
for d, m in walk("img").items():
    if "config" not in m: continue
    cfg = json.loads(blob("img", m["config"]["digest"]))
    att = any("in-toto" in l.get("mediaType", "") for l in m["layers"])
    print(f"\n== manifest {d[7:19]} {cfg.get('os')}/{cfg.get('architecture')} {'attestation' if att else 'image'} layers={len(m['layers'])}")
    if att or m.get("artifactType"):
        for l in m["layers"]:
            raw = blob("img", l["digest"]); h = collections.defaultdict(list); look("att", l.get("annotations", {}).get("in-toto.io/predicate-type", l["mediaType"]), raw, h)
            print("  ", l.get("annotations", {}).get("in-toto.io/predicate-type", l["mediaType"]), len(raw), "words:", sorted(k[1] for k in h), "mail domains:", sorted({x.split(b'@')[1].decode() for x in MAIL.findall(raw)})[:12], "secrets field:", b'"secrets"' in raw)
        continue
    c = cfg["config"]
    print("  env names:", [e.split("=")[0] for e in c.get("Env", [])], "user:", c.get("User"))
    print("  labels:", {k.split(".")[-1]: v[:60] for k, v in c.get("Labels", {}).items()})
    own = [i for i, x in enumerate(cfg["rootfs"]["diff_ids"]) if x not in basediff]
    print("  base layers identical to python:3.12-slim:", len(m["layers"]) - len(own), "own:", len(own))
    for h in cfg["history"][-22:]:
        s = h.get("created_by", ""); print("   hist:", re.sub(r"\s+", " ", s)[:150])
    files = {}
    for i in own:
        l = m["layers"][i]; names = 0
        out = f"{B}/x/{cfg['architecture']}/{i}"
        with tarfile.open(fileobj=io.BytesIO(blob("img", l["digest"])), mode="r:*") as t:
            for e in t:
                names += 1
                if e.isfile():
                    data = t.extractfile(e).read(); files[e.name] = data
                    p = os.path.normpath(os.path.join(out, e.name))
                    assert p.startswith(out); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "wb").write(data)
                elif not e.isdir() and not e.name.startswith("opt/venv"): print("    special", e.name, e.type)
        print(f"    layer {i}: {names} entries, {l['size']} bytes")
    site = "opt/venv/lib/python3.12/site-packages/"
    rec = {}; dists = []
    for p, data in files.items():
        if p.endswith(".dist-info/RECORD"):
            dists.append(p.split("/")[-2][:-10])
            for row in csv.reader(io.StringIO(data.decode())):
                if row: rec[os.path.normpath(site + row[0])] = row[1]
    print("    packages:", " ".join(sorted(dists)))
    bad = []; extra = []
    for p, data in files.items():
        r = rec.get(p)
        if r is None: extra.append(p)
        elif r and r.split("=", 1)[1].rstrip("=") != base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("="): bad.append(p)
    print("    files:", len(files), "not matching their package record:", bad[:20])
    pyc = [p for p in extra if p.endswith(".pyc")]; rest = [p for p in extra if not p.endswith(".pyc")]
    print("    not in any package record:", len(pyc), "compiled .pyc and", len(rest), "others:"); [print("       ", p, len(files[p])) for p in rest[:80]]
    ck = {p[len(site):]: hashlib.sha256(x).hexdigest() for p, x in files.items() if p.startswith(site + "chaos_kitten") and not p.endswith(".pyc")}
    print("    our files:", len(ck), "same as PyPI:", sum(pypi.get(k) == v for k, v in ck.items()), "differ:", [k for k, v in ck.items() if k in pypi and pypi[k] != v], "only in image:", [k for k in ck if k not in pypi], "only on PyPI:", [k for k in pypi if k not in ck])
    hits = collections.defaultdict(list)
    for p, x in files.items(): look("file", p, x, hits)
    for (_, w), ps in sorted(hits.items()): print(f"    word {w!r}: {len(ps)} files, e.g.", ps[:6])
    print("    suspicious names:", [p for p in files if SUS.search(p)][:40])
    mails = collections.Counter(x.split(b"@")[1].decode() for p, x in files.items() if p.startswith(site + "chaos_kitten") for x in MAIL.findall(x)); print("    mail domains in our files:", dict(mails))
