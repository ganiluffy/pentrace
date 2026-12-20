"""Write the job's ZAP Automation Framework plan, limited to the target URL's origin."""

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from pentrace.db import Assessment, Job


def plan(url: str, *, active: bool, rate: int, workdir: Path) -> dict[str, Any]:
    u = urlsplit(url)
    origin = f"{u.scheme}://{u.netloc}"
    jobs: list[dict[str, Any]] = [
        {"type": "spider", "parameters": {"maxDuration": 5, "threadCount": 2}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 10}},
    ]
    if active:
        jobs.append(
            {
                "type": "activeScan",
                "parameters": {
                    "maxScanDurationInMins": 30,
                    "threadPerHost": 2,
                    "delayInMs": 1000 // max(rate, 1),
                },
            }
        )
    jobs.append(
        {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": str(workdir),
                "reportFile": "output.json",
            },
        }
    )
    return {
        "env": {
            "contexts": [
                {"name": "pentrace", "urls": [url], "includePaths": [re.escape(origin) + "(/.*)?"]}
            ],
            "parameters": {"failOnError": True, "progressToStdout": True},
        },
        "jobs": jobs,
    }


def prepare(job: Job, built: Any, workdir: Path, a: Assessment) -> dict[str, str]:
    url = built.parsed.extra_targets[0]
    path = workdir / "plan.yaml"
    data = plan(url, active=built.profile.impact == "intrusive", rate=a.rate_limit, workdir=workdir)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    old = next(t for t in built.argv if t.endswith("-plan.yaml"))
    return {old: str(path)}
