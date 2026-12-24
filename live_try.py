"""Temporary: runs the real command on real addresses and shows what it says."""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAIN = "a2f9dd5e"
G = "https://github.com/"
TRIES = [
    # address, exit code that is expected
    ("https://skills.sh/anthropics/skills/pdf", 0),
    (G + "anthropics/skills/tree/main/skills/pdf", 0),
    (G + "anthropics/skills", None),
    ("https://raw.githubusercontent.com/anthropics/skills/main/skills/pdf/SKILL.md", 0),
    (G + "trailofbits/skills", None),
    (G + "microsoft/skills/tree/main/.github/skills", None),
    (G + "Last-Neuron/chaos-kitten/tree/21d4f7ca972a5efee7e61c62cc98481136688fd6", None),
    (G + "Last-Neuron/chaos-kitten/tree/" + MAIN, None),
    (G + "Last-Neuron/chaos-kitten/tree/refs/pull/350/head", None),
    (G + "Last-Neuron/no-such-repository", 3),
    (G + "microsoft/skills/tree/main/.github/skills/azure-ai-ml-py", 0),
    (G + "google/skills", None),
    (G + "Last-Neuron/chaos-kitten/blob/main/AGENTS.md", None),
    (G + "Last-Neuron/chaos-kitten/tree/claude/fetch-audit", 0),
    ("https://skills.sh/vercel-labs/agent-skills/web-design-guidelines", None),
    ("https://pypi.org/robots.txt", 0),
    ("https://google.com/SKILL.md", 3),
    ("https://localtest.me/SKILL.md", 3),
    ("https://127.0.0.1/SKILL.md", 3),
    ("https://2130706433/SKILL.md", 3),
    ("https://localhost/SKILL.md", 3),
    ("https://169.254.169.254/latest/meta-data/a.md", 3),
    ("https://[::ffff:127.0.0.1]/SKILL.md", 3),
    ("https://expired.badssl.com/SKILL.md", 3),
    ("https://example.com/", 2),
    ("http://example.com/SKILL.md", 2),
]
wrong = 0
for address, expected in TRIES:
    with tempfile.TemporaryDirectory() as folder:
        start = time.monotonic()
        done = subprocess.run(
            [sys.executable, "-m", "chaos_kitten", "fetch-audit", address, "--json-output"],
            capture_output=True, text=True, cwd=folder, encoding="utf-8", timeout=200, check=False,
        )
        left = [p.name for p in Path(folder).iterdir()]
    took = time.monotonic() - start
    ok = not left and (expected is None or expected == done.returncode)
    wrong += not ok
    print("=" * 100)
    print("OK " if ok else "BAD", done.returncode, f"{took:.1f}s", address, "left:", left)
    try:
        summary = json.loads(done.stdout)
        keep = ("status", "findings", "endpoints", "requests_sent", "counts", "error", "target")
        print({k: summary[k] for k in keep if k in summary})
    except ValueError:
        print("no JSON:", done.stdout[:500])
    print(done.stderr[:2500].replace("::", ": :"))
sys.exit(1 if wrong else 0)
