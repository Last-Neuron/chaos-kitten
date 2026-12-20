"""Credentials embedded in URLs (``https://user:password@host/...``).

A target ``base_url``, a spec URL or an MCP endpoint may carry HTTP Basic
credentials in its *userinfo*. The scanner uses them for the requests that
need them, but they must never be persisted or displayed: every place that
stores or shows such a URL (scan results, events, logs, reports, the server
API, the CLI) masks it with :func:`mask_url_credentials`, and the redactor
treats the password as a configured secret (:func:`url_secrets`), so a
target that reflects it in a response is masked too.

Stdlib only: the models use it.
"""

from __future__ import annotations

import base64
import re
from typing import Final
from urllib.parse import unquote

#: What replaces a password (or a username given alone, often a token).
URL_SECRET_MASK: Final = "***"

#: ``scheme://userinfo@`` anywhere in a text. The userinfo runs to the *last*
#: ``@`` of the authority (as ``urlsplit`` and browsers parse it), so a
#: password with a raw ``@`` is masked entirely.
_USERINFO: Final = re.compile(
    r"([A-Za-z][A-Za-z0-9+.\-]{0,30}://)([^/?#\s@]*(?:@[^/?#\s@]*)*)@"
)


def _mask_userinfo(match: re.Match[str]) -> str:
    user, sep, _password = match.group(2).partition(":")
    shown = f"{user}:{URL_SECRET_MASK}" if sep else URL_SECRET_MASK
    return f"{match.group(1)}{shown}@"


def mask_url_credentials(text: str) -> str:
    """Mask the credentials of every URL in ``text``.

    ``http://alice:s3cret@api.test/v1`` → ``http://alice:***@api.test/v1``;
    a username alone (``https://TOKEN@host``) becomes ``https://***@host``.
    Text without such URLs is returned unchanged; masking is idempotent.
    """
    if not text or "@" not in text or "://" not in text:
        return text
    return _USERINFO.sub(_mask_userinfo, text)


def strip_url_credentials(url: str) -> str:
    """``url`` without its userinfo (``http://u:p@host/x`` → ``http://host/x``)."""
    match = _USERINFO.match(url)
    return url[: match.start(2)] + url[match.end(0) :] if match else url


def url_credentials(url: str | None) -> tuple[str, str | None] | None:
    """``(username, password)`` from the userinfo of ``url`` (percent-decoded).

    ``None`` when ``url`` has no userinfo; ``password`` is ``None`` when only a
    username is given.
    """
    if not url:
        return None
    match = _USERINFO.match(url.strip())
    if match is None:
        return None
    user, sep, password = match.group(2).partition(":")
    if not user and not sep:
        return None
    return unquote(user), (unquote(password) if sep else None)


def basic_token(username: str, password: str | None) -> str:
    """``base64(username:password)`` — the credentials of an HTTP Basic header."""
    return base64.b64encode(f"{username}:{password or ''}".encode()).decode("ascii")


def basic_authorization(url: str | None) -> str | None:
    """The ``Authorization: Basic …`` value for the credentials of ``url``."""
    creds = url_credentials(url)
    if creds is None:
        return None
    return f"Basic {basic_token(*creds)}"


def credential_secrets(username: str, password: str | None) -> list[str]:
    """The secret values of URL credentials, for the redactor.

    The password and the ``Basic`` token built from the credentials; a
    username given without a password is itself treated as the secret
    (``https://<token>@host``).
    """
    out = [password] if password else [username]
    out.append(basic_token(username, password))
    return [value for value in dict.fromkeys(out) if value]


def url_secrets(url: str | None) -> list[str]:
    """:func:`credential_secrets` of the userinfo of ``url`` (also the raw,
    still percent-encoded password)."""
    creds = url_credentials(url)
    if creds is None or url is None:
        return []
    match = _USERINFO.match(url.strip())
    assert match is not None
    raw_user, _sep, raw_password = match.group(2).partition(":")
    raw = raw_password if creds[1] is not None else raw_user
    return [v for v in dict.fromkeys([raw, *credential_secrets(*creds)]) if v]


__all__ = [
    "URL_SECRET_MASK",
    "basic_authorization",
    "basic_token",
    "credential_secrets",
    "mask_url_credentials",
    "strip_url_credentials",
    "url_credentials",
    "url_secrets",
]
