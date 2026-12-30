"""Take credentials out of a text before a model gets it (for ``smart-audit``).

Two things can go wrong here: a key leaves the computer, or an attack is masked and nobody
reads it. So a value goes when it has a known form, or stands where a credential belongs
and looks like one. What goes is always one word without shell characters and without the
address of a host, because that is where an order would be. Everything around it stays: the
name in front of it, the host a webhook leads to, the text between two lines of a key.

This is a net, not a promise. A password that looks like ordinary text stays in.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Final

from chaos_kitten.audit.configs import is_credential_name
from chaos_kitten.url_credentials import URL_SECRET_MASK, mask_url_credentials

MASK: Final = "[REDACTED]"

Span = tuple[int, int]

# --------------------------------------------------------------- known forms

#: What the services call their keys, each with its own beginning. Of a webhook only the
#: secret end goes, so that a reader still sees where the data is sent.
_KNOWN: Final = re.compile(
    r"(?<![0-9A-Za-z_])(?:"
    r"(?:https://hooks\.slack\.com/(?:services|workflows|triggers)/)"
    r"(?P<slack>[0-9A-Za-z/]{20,255})"
    r"|https://(?:[a-z]{1,10}\.)?discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/\d{5,25}/"
    r"(?P<discord>[0-9A-Za-z_\-]{20,255})"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ASCA)[0-9A-Z]{16}(?![0-9A-Za-z])"
    r"|AIza[0-9A-Za-z_\-]{35}"
    r"|ya29\.[0-9A-Za-z_\-]{20,2048}"
    r"|gh[pousr]_[0-9A-Za-z]{30,255}"
    r"|github_pat_[0-9A-Za-z_]{40,255}"
    r"|gl(?:pat|oas|dt|rt|cbt|ptt|ft|soat|agent)-[0-9A-Za-z_.\-]{20,255}"
    r"|npm_[0-9A-Za-z]{30,255}"
    r"|pypi-[0-9A-Za-z_\-]{50,1000}"
    r"|dckr_(?:pat|oat)_[0-9A-Za-z_\-]{20,255}"
    r"|figd_[0-9A-Za-z_\-]{20,255}"
    r"|secret_[0-9A-Za-z]{40,50}(?![0-9A-Za-z_])"
    r"|ATATT[0-9A-Za-z_\-=]{50,400}"
    r"|dapi[0-9a-f]{32}"
    r"|hv[sbr]\.[0-9A-Za-z_\-]{20,300}"
    r"|GOCSPX-[0-9A-Za-z_\-]{20,60}"
    r"|nvapi-[0-9A-Za-z_\-]{40,120}"
    r"|sntry[su]_[0-9A-Za-z+/=_]{40,400}"
    r"|hf_[0-9A-Za-z]{30,255}"
    r"|(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{10,255}"
    r"|whsec_[0-9A-Za-z+/=]{20,255}"
    r"|xox[a-z]-[0-9A-Za-z\-%]{10,500}"
    r"|xapp-[0-9A-Za-z\-]{20,255}"
    r"|SK[0-9a-f]{32}(?![0-9A-Za-z])"
    r"|SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}"
    r"|(?<!-)eyJ[0-9A-Za-z_\-]{8,8192}\.[0-9A-Za-z_\-]{8,16384}\.[0-9A-Za-z_\-]{8,2048}"
    r"|do[opr]_v1_[0-9a-f]{60,70}"
    r"|shp(?:at|ca|pa|ss)_[0-9A-Fa-f]{32}"
    r"|lin_(?:api|oauth)_[0-9A-Za-z]{30,255}"
    r"|ntn_[0-9A-Za-z]{40,255}"
    r"|sb[ps]_[0-9A-Za-z_]{30,255}|sb_secret_[0-9A-Za-z_\-]{20,255}"
    r"|gsk_[0-9A-Za-z]{40,255}"
    r"|xai-[0-9A-Za-z]{60,255}"
    r"|r8_[0-9A-Za-z]{30,60}"
    r"|pplx-[0-9A-Za-z]{40,255}"
    r"|tvly-[0-9A-Za-z\-]{20,255}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{50,64}"
    r"|(?P<telegram>\d{8,10}:AA[0-9A-Za-z_\-]{33})"
    r")"
    # A bot's token stands right behind "/bot" in an address.
    r"|(?<=/bot)\d{8,10}:AA[0-9A-Za-z_\-]{33}"
)
#: Keys of model providers. The beginning is short, so the rest has to look like a key.
_SK: Final = re.compile(r"(?<![0-9A-Za-z_\-])sk-[0-9A-Za-z_\-]{20,400}")


#: What a text writes where the reader is to put a key.
_PLACEHOLDER: Final = re.compile(
    r"\$\{|\$\(|^\$\w*$|%\w{1,64}%|\{\{|<[^>]{1,80}>|\.\.\.|\u2026|x{4,}|\*{3,}"
    r"|(?:^|[^0-9a-z])(?:your|insert|replace|change|todo|dummy|placeholder|redacted)"
    r"(?:$|[^0-9a-z])|example",
    re.IGNORECASE,
)


def is_placeholder(value: str) -> bool:
    return _PLACEHOLDER.search(value) is not None


def _known(text: str) -> Iterator[Span]:
    for match in _KNOWN.finditer(text):
        part = match.lastgroup if match.lastgroup in ("slack", "discord") else 0
        if not is_placeholder(match[part]):
            yield match.span(part)
    for match in _SK.finditer(text):
        if _is_mixed(match[0]) and not is_placeholder(match[0]):
            yield match.span()


# -------------------------------------------------------------- private keys

_KEY_BEGINS: Final = re.compile(
    r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----"
)
_KEY_ENDS: Final = "-----END"
_LONGEST_KEY: Final = 16_384
_RUN: Final = re.compile(r"[0-9A-Za-z+/=]{16,}")


def _private_keys(text: str) -> Iterator[list[Span]]:
    """The lines of every private key. Words between them stay, because a line that only
    says that a key begins must not hide what comes after it."""
    begins = [match.span() for match in _KEY_BEGINS.finditer(text)]
    nexts = [*(start for start, _ in begins[1:]), len(text)]
    for (_, start), after in zip(begins, nexts, strict=False):
        limit = min(start + _LONGEST_KEY, after)
        end = text.find(_KEY_ENDS, start, limit)
        found = [
            match.span()
            for match in _RUN.finditer(text, start, end if end >= 0 else limit)
            if _is_mixed(match[0]) and re.search(r"[A-Z]", match[0])
        ]
        if found:
            yield found


# ------------------------------------------------------------ after a name

_WORD: Final = re.compile(r"(?<![0-9A-Za-z_\-])-{0,2}[A-Za-z_][\w\-]{1,60}")
#: Names of credentials that the audit does not know, because they are common words, too.
_NAME: Final = re.compile(
    r"(?:passw(?:or)?d|passphrase|passcode|secret|token|api_?key|accountkey|credentials?)$"
    r"|[a-z0-9][_\-]key$|(?:^|[_\-])(?:pass|cookie|dsn|session)$",
    re.IGNORECASE,
)
_CAMEL: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
#: "API key", in two words.
_KIND_OF_KEY: Final = re.compile(
    r"(?:^|[^0-9A-Za-z])(?:api|access|secret|auth|account|private|encryption|signing|master|"
    r"license|service)[ \t]$",
    re.IGNORECASE,
)
_Q: Final = r"\\{0,3}[\"'`]"
#: What stands between a name and its value: ``KEY = "``, ``"key": "``, ``--key ``,
#: ``"--key", "``, ``environ["KEY"] = "``, ``key: string = "``, ``**Key:** ``, ``| Key | ``,
#: ``"name": "KEY", "value": "``.
_BETWEEN: Final = re.compile(
    rf"(?:{_Q})?\]?\*{{0,2}}"
    r"(?:"
    rf"(?P<pair>(?:{_Q})?,?\s{{1,40}}(?:{_Q})?value(?:{_Q})?\s{{0,3}}[:=]\s{{0,3}})"
    r"|(?::[ \t]{0,3}(?:string|str|String))?[ \t]{0,3}(?P<equals>=>|:=|[:=])\*{0,2}[ \t]{0,3}"
    r"|(?P<beside>,\s{0,60}|[ \t]{1,8}(?:\|[ \t]{0,8})?)"
    r")"
    r"(?P<scheme>[\"'`]?(?:bearer|basic|token)[ \t]{1,3})?"
    rf"(?P<quote>{_Q})?",
    re.IGNORECASE,
)
_VALUE: Final = re.compile(r"[^\s\"'`,;&|$(){}<>\[\]\\=]{4,500}={0,2}")
#: In quotes a password can have any sign in it.
_QUOTED: Final = re.compile(r"[^\s\"'`\\]{6,500}(?=\\{0,3}[\"'`])")
#: ... but nothing that a shell runs, and no address.
_RUNS: Final = re.compile(
    r"\$[({]|[`<>|]|://|(?:[0-9a-z\-]{1,63}\.){1,8}[a-z]{2,12}(?:[/:]|$)", re.IGNORECASE
)
_AUTHORIZATION: Final = re.compile(
    r"\b(?:bearer[ \t]{1,3}([0-9A-Za-z._~+/=\-]{16,4000})"
    r"|basic[ \t]{1,3}([0-9A-Za-z+/]{12,4000}={0,2})(?![0-9A-Za-z._~\-]))",
    re.IGNORECASE,
)
#: ``curl -u name:password``, ``sshpass -p password``, ``mysql -ppassword``,
#: ``login name password word``.
_LOGIN: Final = re.compile(
    r"(?:\s(?:-u|--user)[ \t=]{1,3}[\"']?[^\s:\"'$/]{1,80}:(?!//)"
    r"|\bsshpass[ \t]{1,3}-p[ \t]{0,3}[\"']?"
    r"|\bdocker[ \t]{1,3}login\b[^\n]{0,120}?[ \t]-p[ \t]{1,3}[\"']?"
    r"|\b(?:mysql|mysqldump|mariadb)\b[^\n]{0,120}?[ \t]-p[\"']?"
    r"|\blogin[ \t]{1,3}\S{1,80}\s{1,8}password[ \t]{1,3})"
    r"([^\s\"'`$(){}<>|;&]{6,200})",
    re.IGNORECASE,
)
_HOST_OR_PATH: Final = re.compile(
    r"[/~.@%]|[a-z][a-z0-9+.\-]{1,20}://|(?:[a-z0-9\-]{1,63}\.){1,8}[a-z]{2,12}(?:[/:]|$)",
    re.IGNORECASE,
)
#: The secret key of AWS can begin like a path.
_AWS: Final = re.compile(r"[0-9A-Za-z/+]{40}")
#: Words with hyphens are a name, such as that of a package. This is an id: 8-4-4-4-12.
_NAME_OF_A_THING: Final = re.compile(r"[a-z0-9]{1,40}(?:[\-_.][a-z0-9]{1,40}){1,9}")
_ID: Final = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NOT_A_PASSWORD: Final = frozenset(
    "password passwort required optional undefined disabled enabled anonymous redacted "
    "changeme yourpassword".split()
)


def _is_mixed(value: str) -> bool:
    """Letters and digits, not only a word with a number at its end."""
    turns = len(re.findall(r"(?<=[A-Za-z])\d|(?<=\d)[A-Za-z]", value))
    cases = bool(re.search(r"[a-z]", value)) + bool(re.search(r"[A-Z]", value))
    return turns >= 3 or (turns >= 1 and cases == 2)


def _is_code(value: str) -> bool:
    """``process.env.API_KEY_2``: where a value comes from, not the value."""
    parts = value.split(".")
    return len(parts) > 1 and all(p.isidentifier() and not _is_mixed(p) for p in parts)


def _is_credential(name: str, value: str, *, given: bool, firm: bool) -> bool:
    """Whether ``value`` behind ``name`` is one.

    ``given`` when the text gives the name this value, not only puts it beside it. ``firm``
    when the value is in quotes, or in a line such as ``DB_PASSWORD=...``.
    """
    password = re.search(r"pass|pwd", name, re.IGNORECASE) is not None
    if not re.search(r"\d", value):
        # Only a password can be a word, and only where nothing else can stand.
        looks = (
            given
            and firm
            and len(value) >= 8
            and (password or "secret" in name.lower())
            and re.sub(r"[^a-z]", "", value.lower()) not in _NOT_A_PASSWORD
            and "-" not in value
            and not value.isupper()  # The name of a variable, not what is in it.
        )
    elif not re.search(r"[A-Za-z]", value):
        looks = False
    elif given and is_credential_name(name):
        looks = len(value) >= (8 if firm or password else 12)
    elif given:
        looks = len(value) >= (8 if password else 16) and (
            password or (_is_mixed(value) and "/" not in value)
        )
    else:
        looks = len(value) >= 12 and _is_mixed(value)
        if _NAME_OF_A_THING.fullmatch(value) and not _ID.fullmatch(value):
            looks = False
    if not looks or _is_code(value) or is_placeholder(value):
        return False
    return _HOST_OR_PATH.match(value) is None or (
        _AWS.fullmatch(value) is not None
        and _is_mixed(value)
        and value.count("/") <= 4
        and "key" in name.lower()
    )


def _value(text: str, between: re.Match[str]) -> re.Match[str] | None:
    if between["quote"]:
        quoted = _QUOTED.match(text, between.end())
        if quoted and not _RUNS.search(quoted[0]):
            return quoted
    return _VALUE.match(text, between.end())


def _is_name(text: str, word: re.Match[str]) -> bool:
    name = word[0].lstrip("-")
    if name.lower() == "key":
        # ``--key x``, ``?key=x`` and "API key: x", but not every key of a dictionary.
        before = text[max(0, word.start() - 20) : word.start()]
        return (
            word[0].startswith("--")
            or before.endswith(("?", "&"))
            or _KIND_OF_KEY.search(before) is not None
        )
    return is_credential_name(name) or _NAME.search(_CAMEL.sub("_", name)) is not None


def _named(text: str) -> Iterator[Span]:
    for word in _WORD.finditer(text):
        if not _is_name(text, word):
            continue
        between = _BETWEEN.match(text, word.end())
        value = _value(text, between) if between else None
        if (
            between is None
            or value is None
            or text[value.end() : value.end() + 1] in ("(", "[")
        ):
            continue  # What follows is code: ``token = read2(...)``.
        name = word[0].lstrip("-")
        given = between["beside"] is None
        firm = bool(between["quote"]) or (
            between["equals"] == "=" and name.isupper() and between[0] == "="
        )
        if _is_credential(name, value[0], given=given, firm=firm):
            yield value.span()


def _logins(text: str) -> Iterator[Span]:
    for match in _AUTHORIZATION.finditer(text):
        part = 1 if match[1] else 2
        value = match[part]
        if (
            _is_mixed(value)
            and not is_placeholder(value)
            and not _HOST_OR_PATH.match(value)
        ):
            yield match.span(part)
    for match in _LOGIN.finditer(text):
        if re.search(r"\d", match[1]) and not is_placeholder(match[1]):
            yield match.span(1)


def _addresses(text: str) -> tuple[str, int]:
    """Without the passwords in ``https://name:password@host``."""
    # ``git@`` in the address of a repository is no secret.
    parts = [mask_url_credentials(part) for part in text.split("://git@")]
    masked = "://git@".join(parts)
    found = masked.count(f"{URL_SECRET_MASK}@") - text.count(f"{URL_SECRET_MASK}@")
    return masked, max(found, int(masked != text))


# ----------------------------------------------------------------- together


def mask(text: str) -> tuple[str, int]:
    """``text`` without what looks like a credential, and how many there were.

    It keeps its lines. A command that reads a key from its place, such as
    ``token=$(cat ~/.npmrc)``, stays: it is what the model has to see.
    """
    keys = list(_private_keys(text))
    of_a_key = {span for lines in keys for span in lines}
    spans = sorted(
        [*of_a_key, *_known(text), *_named(text), *_logins(text)],
        key=lambda span: (span[0], -span[1]),
    )
    parts: list[str] = []
    end, count = 0, len(keys)
    for start, stop in spans:
        if start >= end:
            parts += [text[end:start], MASK]
            count += (start, stop) not in of_a_key
        end = max(end, stop)
    masked = "".join([*parts, text[end:]])
    masked, more = _addresses(masked)
    return masked, count + more


__all__ = ["MASK", "mask"]
