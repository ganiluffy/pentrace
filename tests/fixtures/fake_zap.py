"""Test stand-in for ZAP - SIMULATED output, never shipped or used outside tests.

Reads the Automation Framework plan PENTRACE wrote and writes a traditional-json report.
"""

import json
import sys
from pathlib import Path

import yaml


def main() -> int:
    args = sys.argv[1:]
    if "-version" in args:
        print("2.16.0")
        return 0
    plan = yaml.safe_load(Path(args[args.index("-autorun") + 1]).read_text(encoding="utf-8"))
    url = plan["env"]["contexts"][0]["urls"][0].rstrip("/")
    report = next(j for j in plan["jobs"] if j["type"] == "report")["parameters"]
    types = [j["type"] for j in plan["jobs"]]
    print("Job spider started", flush=True)
    print(f"Jobs: {', '.join(types)}", flush=True)
    alerts = [
        {
            "pluginid": "10038",
            "alertRef": "10038-1",
            "alert": "Content Security Policy (CSP) Header Not Set",
            "riskcode": "2",
            "confidence": "3",
            "desc": "<p>CSP is an added layer of security &amp; more.</p>",
            "solution": "<p>Set the Content-Security-Policy header.</p>",
            "reference": "<p>https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP</p>",
            "cweid": "693",
            "instances": [
                {"uri": f"{url}/", "method": "GET"},
                {"uri": f"{url}/login", "method": "GET"},
                {"uri": "https://cdn.example.org/x.js", "method": "GET"},
            ],
        },
        {
            "pluginid": "10096",
            "alertRef": "10096",
            "alert": "Timestamp Disclosure - Unix",
            "riskcode": "0",
            "confidence": "1",
            "desc": "<p>A timestamp was disclosed.</p>",
            "cweid": "497",
            "instances": [{"uri": f"{url}/", "method": "GET"}],
        },
        {
            "pluginid": "1",
            "alert": "Marked false positive",
            "riskcode": "3",
            "confidence": "0",
            "instances": [{"uri": f"{url}/", "method": "GET"}],
        },
    ]
    if "activeScan" in types:
        alerts.append(
            {
                "pluginid": "40012",
                "alertRef": "40012",
                "alert": "Cross Site Scripting (Reflected)",
                "riskcode": "3",
                "confidence": "2",
                "desc": "<p>Reflected XSS.</p>",
                "cweid": "79",
                "instances": [{"uri": f"{url}/search?q=x", "method": "GET", "param": "q"}],
            }
        )
    out = Path(report["reportDir"]) / report["reportFile"]
    out.write_text(json.dumps({"@version": "2.16.0", "site": [{"@name": url, "alerts": alerts}]}))
    print("Automation plan succeeded!", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
