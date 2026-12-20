"""Mask secrets in evidence *display copies*. The evidence file itself is never changed."""

import re
from collections.abc import Callable

MASK = "<redacted>"
_RULES: list[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]]] = [
    # HTTP headers that carry credentials or sessions
    (re.compile(r"(?im)^((?:proxy-)?authorization:\s*\S+\s+)\S+"), rf"\1{MASK}"),
    (re.compile(r"(?im)^((?:set-)?cookie:\s*)(.*)$"), lambda m: m.group(1) + _cookies(m.group(2))),
    (re.compile(r"(?im)^(x-api-key:\s*|x-auth-token:\s*)\S+"), rf"\1{MASK}"),
    # key=value / "key": "value" pairs in bodies, URLs and JSON
    (
        re.compile(
            r"(?i)([\"']?\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|"
            r"session(?:id)?)\b[\"']?\s*[:=]\s*[\"']?)([^\"'&\s,;}]+)"
        ),
        rf"\1{MASK}",
    ),
    # base64 request/response blobs in Burp XML exports
    (
        re.compile(r'(<(request|response)\b[^>]*base64="true"[^>]*>)(.*?)(</\2>)', re.S),
        rf"\1{MASK} (base64 HTTP message - see the raw file)\4",
    ),
]


def _cookies(v: str) -> str:
    # ponytail: Set-Cookie attributes (Path=/) get masked too - harmless, keeps one rule
    return re.sub(r"(^|;\s*)([^=;\s]+)=[^;]*", rf"\1\2={MASK}", v)


def redact(text: str) -> str:
    for rx, repl in _RULES:
        text = rx.sub(repl, text)
    return text
