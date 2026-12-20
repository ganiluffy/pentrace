"""Built-in HTTP security check: response headers, cookies, TLS, redirects.

Run by PENTRACE as a job (python -m pentrace.tools.httpsec.check --url URL --output FILE).
Every redirect hop is checked against the job's scope.json before it is followed. Cookie values
are never written anywhere - only names and attributes.
"""

import argparse
import http.client
import json
import re
import ssl
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from pentrace.tools.httpsec.scopefile import Scope

UA = "PENTRACE-httpsec/1 (authorized security assessment)"
MAX_REDIRECTS = 5


def say(kind: str, data: dict[str, Any]) -> None:
    print(kind, json.dumps(data), flush=True)


def fetch(url: str, verify: bool) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
    u = urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    tls: dict[str, Any] = {}
    conn: http.client.HTTPConnection
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname or "", port, timeout=15, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname or "", port, timeout=15)
    try:
        conn.request("GET", path, headers={"User-Agent": UA})
        resp = conn.getresponse()
        resp.read(1 << 20)
        if isinstance(conn, http.client.HTTPSConnection) and conn.sock is not None:
            sock = conn.sock
            assert isinstance(sock, ssl.SSLSocket)  # noqa: S101
            tls = {"version": sock.version(), "cipher": (sock.cipher() or ("",))[0]}
        return resp.status, resp.getheaders(), tls
    finally:
        conn.close()


def check(url: str, sc: Scope) -> dict[str, Any]:
    result: dict[str, Any] = {"url": url, "redirects": [], "blocked": [], "checks": []}
    checks: list[dict[str, str]] = result["checks"]

    def add(cid: str, sev: str, title: str, detail: str, cwe: str = "") -> None:
        checks.append({"id": cid, "severity": sev, "title": title, "detail": detail, "cwe": cwe})
        say("FINDING", {"severity": sev, "name": title, "where": result["final_url"]})

    current = url
    for _ in range(MAX_REDIRECTS + 1):
        d = sc.check(current)
        if not d.allowed:
            result["blocked"].append({"url": current, "reason": d.reason})
            say("BLOCKED", {"url": current, "reason": d.reason})
            if current == url:
                raise SystemExit(f"target is out of scope: {d.reason}")
            break
        result["final_url"] = current
        try:
            status, headers, tls = fetch(current, verify=True)
        except ssl.SSLCertVerificationError as e:
            add(
                "tls-untrusted",
                "medium",
                "TLS certificate is not trusted",
                f"Certificate verification failed: {e.verify_message}.",
                "CWE-295",
            )
            status, headers, tls = fetch(current, verify=False)
        print(f"GET {current} -> {status}", flush=True)
        if status in (301, 302, 303, 307, 308):
            location = next((v for k, v in headers if k.lower() == "location"), "")
            nxt = urljoin(current, location)
            result["redirects"].append({"from": current, "to": nxt, "status": status})
            current = nxt
            continue
        break
    else:
        raise SystemExit("too many redirects")

    final = result["final_url"]
    h = {k.lower(): v for k, v in headers}
    cookies = [v for k, v in headers if k.lower() == "set-cookie"]
    result["status"], result["tls"] = status, tls
    # never store cookie values (session tokens): keep name + attributes only
    result["headers"] = {k: v for k, v in h.items() if k != "set-cookie"}
    result["cookies"] = [re.sub(r"^([^=;]+)=[^;]*", r"\1=<redacted>", c) for c in cookies]
    https = final.startswith("https://")

    if not https:
        add(
            "no-https",
            "low",
            "Site is served without HTTPS",
            "The final page was delivered over plain HTTP; traffic can be read and changed in "
            "transit.",
            "CWE-319",
        )
    if https and "strict-transport-security" not in h:
        add(
            "missing-hsts",
            "low",
            "Missing Strict-Transport-Security header",
            "Without HSTS a browser can be downgraded to HTTP on the first visit.",
            "CWE-523",
        )
    if tls.get("version") in ("SSLv3", "TLSv1", "TLSv1.1"):
        add(
            "old-tls",
            "medium",
            f"Outdated TLS version {tls['version']} accepted",
            "TLS 1.0/1.1 are deprecated (RFC 8996). Use TLS 1.2 or 1.3.",
            "CWE-326",
        )
    csp = h.get("content-security-policy", "")
    if not csp:
        add(
            "missing-csp",
            "low",
            "Missing Content-Security-Policy header",
            "A CSP limits the damage of cross-site scripting.",
            "CWE-693",
        )
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        add(
            "clickjacking",
            "low",
            "Page can be framed (no X-Frame-Options / frame-ancestors)",
            "Other sites can embed this page and trick users into clicking it.",
            "CWE-1021",
        )
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add(
            "missing-nosniff",
            "info",
            "Missing X-Content-Type-Options: nosniff",
            "Browsers may guess content types, which can turn uploads into scripts.",
            "CWE-693",
        )
    if "referrer-policy" not in h:
        add(
            "missing-referrer-policy",
            "info",
            "Missing Referrer-Policy header",
            "Full URLs (which may contain tokens) can leak to other sites in the Referer.",
        )
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        if re.search(r"\d", h.get(name, "")):
            add(
                f"version-{name}",
                "info",
                f"Software version disclosed in {name} header",
                f"{name}: {h[name]} - helps attackers pick known exploits.",
                "CWE-200",
            )
    for c in cookies:
        cname = c.split("=", 1)[0].strip()
        attrs = c.lower()
        if "httponly" not in attrs:
            add(
                f"cookie-httponly-{cname}",
                "low",
                f"Cookie {cname} without HttpOnly",
                "Scripts can read this cookie; XSS can steal it.",
                "CWE-1004",
            )
        if https and "secure" not in attrs:
            add(
                f"cookie-secure-{cname}",
                "low",
                f"Cookie {cname} without Secure",
                "The cookie can be sent over unencrypted HTTP.",
                "CWE-614",
            )
        if "samesite" not in attrs:
            add(
                f"cookie-samesite-{cname}",
                "info",
                f"Cookie {cname} without SameSite",
                "Without SameSite the cookie is sent on cross-site requests (CSRF).",
                "CWE-1275",
            )
    return result


def main() -> int:
    ap = argparse.ArgumentParser(prog="httpsec")
    ap.add_argument("--url", required=True)
    ap.add_argument("--output", required=True)
    a = ap.parse_args()
    try:
        result = check(a.url, Scope())
    except (OSError, http.client.HTTPException) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    Path(a.output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"done: {len(result['checks'])} check(s) failed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
