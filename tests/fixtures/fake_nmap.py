# ruff: noqa: E501  (recorded Nmap XML lines)
"""Test stand-in for nmap - SIMULATED output, never shipped or used outside tests.

Replays Nmap-style stdout (progress + "Discovered open port" lines) and writes -oX XML.
FAKE_NMAP_MODE: normal (default) | slow (sleeps; for cancel/timeout tests) | fail
"""

import os
import sys
import time

XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="{args}" version="7.95" xmloutputversion="1.05">
<host><status state="up" reason="syn-ack"/>
<address addr="{addr}" addrtype="ipv4"/>
<hostnames><hostname name="lab.test" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
<service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.10" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service></port>
<port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/>
<service name="telnet" product="Linux telnetd" method="probed" conf="10"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/>
<service name="http" product="nginx" version="1.18.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="443"><state state="closed" reason="conn-refused"/>
<service name="https" method="table" conf="3"/></port>
</ports></host>
{runstats}</nmaprun>
"""
RUNSTATS = '<runstats><finished time="1" elapsed="3.1" exit="success"/></runstats>\n'


def say(line: str) -> None:
    print(line, flush=True)


def main() -> int:
    args = sys.argv[1:]
    if "--version" in args:
        say("Nmap version 7.95 ( https://nmap.org )")
        return 0
    mode = os.environ.get("FAKE_NMAP_MODE", "normal")
    out = args[args.index("-oX") + 1] if "-oX" in args else None
    addr = args[-1]
    say("Starting Nmap 7.95 ( https://nmap.org ) [SIMULATED]")
    if mode == "fail":
        print("Failed to resolve given hostname/IP: bogus", file=sys.stderr, flush=True)
        return 1
    if out:  # nmap writes the XML header early; a killed scan leaves it incomplete
        with open(out, "w", encoding="utf-8") as f:
            f.write(XML.format(args=" ".join(args), addr=addr, runstats="").split("<host>")[0])
    say("Connect Scan Timing: About 12.50% done; ETC: 10:00 (0:00:21 remaining)")
    say(f"Discovered open port 22/tcp on {addr}")
    if mode == "slow":
        time.sleep(60)
    say(f"Discovered open port 80/tcp on {addr}")
    say(f"Discovered open port 23/tcp on {addr}")
    say("Service scan Timing: About 66.67% done; ETC: 10:00 (0:00:02 remaining)")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(XML.format(args=" ".join(args), addr=addr, runstats=RUNSTATS))
    say("Nmap done: 1 IP address (1 host up) scanned in 3.10 seconds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
