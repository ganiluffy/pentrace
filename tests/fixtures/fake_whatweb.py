"""Test stand-in for WhatWeb - SIMULATED output, never shipped or used outside tests."""

import json
import sys


def main() -> int:
    args = sys.argv[1:]
    if "--version" in args:
        print("WhatWeb version 0.5.5")
        return 0
    out = next(a.split("=", 1)[1] for a in args if a.startswith("--log-json="))
    target = args[-1]
    url = target if "://" in target else f"http://{target}/"
    rec = {
        "target": url,
        "http_status": 200,
        "plugins": {
            "HTTPServer": {"string": ["nginx/1.18.0"]},
            "JQuery": {"version": ["3.4.1"]},
            "IP": {"string": ["127.0.0.1"]},
        },
    }
    print(f"{url} [200 OK] HTTPServer[nginx/1.18.0], JQuery[3.4.1]", flush=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump([rec], f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
