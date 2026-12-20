"""Test stand-in for ffuf - SIMULATED output, never shipped or used outside tests.

Results on stdout, ':: Progress: [n/total]' on stderr, -o JSON - as real ffuf does.
"""

import json
import sys


def main() -> int:
    args = sys.argv[1:]
    if "-V" in args:
        print("ffuf version: 2.1.0")
        return 0
    url = args[args.index("-u") + 1]
    words = open(args[args.index("-w") + 1], encoding="utf-8").read().split()
    out = args[args.index("-o") + 1]
    hits = {"admin": 403, "backup": 200}
    results = []
    for i, w in enumerate(words, 1):
        print(f":: Progress: [{i}/{len(words)}] :: Job [1/1] ::", file=sys.stderr, flush=True)
        if w in hits:
            print(f"{w:<20} [Status: {hits[w]}, Size: 42, Words: 3, Lines: 1]", flush=True)
            results.append(
                {
                    "input": {"FUZZ": w},
                    "status": hits[w],
                    "length": 42,
                    "url": url.replace("FUZZ", w),
                }
            )
    results.append(
        {"input": {"FUZZ": "x"}, "status": 200, "length": 1, "url": "http://203.0.113.9/x"}
    )
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"results": results, "config": {"url": url}}, f)
    return 0


if __name__ == "__main__":
    sys.exit(main())
