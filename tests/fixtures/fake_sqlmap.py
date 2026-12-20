"""Test stand-in for sqlmap - SIMULATED output, never shipped or used outside tests."""

import sys
from pathlib import Path
from urllib.parse import urlsplit

BLOCK = """sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 5523=5523

    Type: time-based blind
    Title: SQLite > 2.0 AND time-based blind (heavy query)
    Payload: id=1 AND 8012=LIKE(CHAR(65),UPPER(HEX(RANDOMBLOB(500000000/2))))
---
"""


def main() -> int:
    args = sys.argv[1:]
    if "--version" in args:
        print("1.8.11#stable")
        return 0
    url = args[args.index("-u") + 1]
    host_dir = Path(args[args.index("--output-dir") + 1]) / (urlsplit(url).hostname or "x")
    host_dir.mkdir(parents=True, exist_ok=True)
    (host_dir / "log").write_text(BLOCK, encoding="utf-8")
    (host_dir / "target.txt").write_text(f"{url} (GET)", encoding="utf-8")
    print("[INFO] testing connection to the target URL", flush=True)
    print(BLOCK, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
