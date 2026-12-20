"""Test stand-in for nuclei - SIMULATED output, never shipped or used outside tests.

Results go to stdout (and -o) as JSONL, -stats-json progress goes to stderr - as real Nuclei does.
"""

import json
import sys


def main() -> int:
    args = sys.argv[1:]
    if "-version" in args:
        print("[INF] Nuclei Engine Version: v3.4.10", file=sys.stderr)
        return 0
    target = args[args.index("-u") + 1]
    out = args[args.index("-o") + 1]
    host = target.split("://")[-1].split("/")[0].split(":")[0]
    results = [
        {
            "template-id": "http-missing-security-headers",
            "info": {
                "name": "HTTP Missing Security Headers",
                "severity": "info",
                "description": "Response lacks recommended security headers.",
                "reference": ["https://owasp.org/www-project-secure-headers/"],
            },
            "type": "http",
            "host": f"http://{host}",
            "matcher-name": "x-frame-options",
            "matched-at": f"http://{host}:80/",
            "ip": host,
            "port": "80",
            "timestamp": "2026-12-07T10:00:00Z",
        },
        {
            "template-id": "CVE-2021-41773",
            "info": {
                "name": "Apache 2.4.49 - Path Traversal",
                "severity": "high",
                "remediation": "Upgrade Apache httpd to 2.4.51 or later.",
                "classification": {
                    "cve-id": ["cve-2021-41773"],
                    "cwe-id": ["cwe-22"],
                    "cvss-score": 7.5,
                },
            },
            "type": "http",
            "host": f"http://{host}",
            "matched-at": f"http://{host}:80/cgi-bin/.%2e/etc/passwd",
            "ip": host,
            "port": "80",
            "curl-command": f"curl -X GET 'http://{host}/cgi-bin/.%2e/etc/passwd'",
        },
        {  # e.g. a template that followed a link elsewhere: must be skipped
            "template-id": "tech-detect",
            "info": {"name": "Tech", "severity": "info"},
            "type": "http",
            "host": "http://203.0.113.7",
            "matched-at": "http://203.0.113.7/",
            "ip": "203.0.113.7",
        },
    ]
    print(json.dumps({"percent": "0", "requests": "0", "total": "40"}), file=sys.stderr, flush=True)
    with open(out, "w", encoding="utf-8") as f:
        for i, r in enumerate(results, 1):
            line = json.dumps(r)
            print(line, flush=True)
            f.write(line + "\n")
            pct = int(100 * i / len(results))
            print(
                json.dumps({"percent": str(pct), "requests": str(i * 13), "total": "40"}),
                file=sys.stderr,
                flush=True,
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
