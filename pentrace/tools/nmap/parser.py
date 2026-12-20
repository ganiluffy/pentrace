"""Nmap output parsing: live stdout lines during the scan, XML (-oX) afterwards.

XML is parsed with defusedxml so a malicious or corrupted file cannot trigger entity attacks.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element  # noqa: S405 - type only; parsing uses defusedxml

from defusedxml import ElementTree as SafeET

_PROGRESS = re.compile(r"About (\d+(?:\.\d+)?)% done(?:; ETC: \S+ \((\S+) remaining\))?")
_DISCOVERED = re.compile(r"Discovered open port (\d+)/(tcp|udp|sctp) on (\S+)")


def live(line: str) -> list[tuple[str, dict[str, Any]]]:
    """Events from one stdout line: real progress (--stats-every) and open ports (-v)."""
    if m := _PROGRESS.search(line):
        return [("job.progress", {"percent": float(m.group(1)), "remaining": m.group(2)})]
    if m := _DISCOVERED.search(line):
        port, proto, addr = m.groups()
        return [("job.discovered", {"address": addr, "port": int(port), "protocol": proto})]
    return []


@dataclass
class Port:
    port: int
    protocol: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    method: str = ""  # "probed" (-sV confirmed) or "table" (guessed from the port number)
    cpes: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class Host:
    address: str
    status: str
    hostname: str = ""
    os_guess: str = ""
    ports: list[Port] = field(default_factory=list)


@dataclass
class ScanResult:
    hosts: list[Host]
    version: str
    args: str
    finished: bool  # False when the scan was interrupted (no <runstats>)


def parse_xml(path: Path) -> ScanResult:
    """Parse an Nmap XML file. Raises ValueError for unreadable/incomplete XML."""
    try:
        root: Element | None = SafeET.parse(path).getroot()
    except Exception as e:  # defusedxml raises several types (ParseError, EntitiesForbidden...)
        raise ValueError(f"cannot parse Nmap XML: {e}") from e
    if root is None or root.tag != "nmaprun":
        raise ValueError("not an Nmap XML file")
    hosts = []
    for h in root.iter("host"):
        addr = next(
            (a.get("addr", "") for a in h.findall("address") if a.get("addrtype") != "mac"), ""
        )
        if not addr:
            continue
        st = h.find("status")
        hn = h.find("hostnames/hostname")
        osm = h.find("os/osmatch")
        host = Host(
            address=addr,
            status=st.get("state", "unknown") if st is not None else "unknown",
            hostname=hn.get("name", "") if hn is not None else "",
            os_guess=(
                f"{osm.get('name', '')} ({osm.get('accuracy', '?')}%)" if osm is not None else ""
            ),
        )
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            host.ports.append(
                Port(
                    port=int(p.get("portid", "0")),
                    protocol=p.get("protocol", "tcp"),
                    state=state.get("state", "unknown") if state is not None else "unknown",
                    name=svc.get("name", "") if svc is not None else "",
                    product=svc.get("product", "") if svc is not None else "",
                    version=svc.get("version", "") if svc is not None else "",
                    extrainfo=svc.get("extrainfo", "") if svc is not None else "",
                    method=svc.get("method", "") if svc is not None else "",
                    cpes=[c.text or "" for c in svc.findall("cpe")] if svc is not None else [],
                    scripts={s.get("id", ""): s.get("output", "") for s in p.findall("script")},
                )
            )
        hosts.append(host)
    return ScanResult(
        hosts=hosts,
        version=root.get("version", ""),
        args=root.get("args", ""),
        finished=root.find("runstats/finished") is not None,
    )
