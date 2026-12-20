"""Scope engine: parse scope rules and decide whether a target may be touched.

Rules come from the assessment (ip, cidr, domain, url). Every target - typed by a user, found by
a tool, or reached through a redirect - goes through `check()` before any packet is sent.

DNS-rebinding defence: hostnames are resolved once here and the returned `ips` must be the ones
used for the connection (pinning). A name that is in scope but resolves to an internal address
(loopback, private, link-local...) is blocked unless that address is itself in scope.
"""

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

Kind = Literal["ip", "cidr", "domain", "url"]
IP = ipaddress.IPv4Address | ipaddress.IPv6Address
Net = ipaddress.IPv4Network | ipaddress.IPv6Network
Resolver = Callable[[str], list[str]]

# Broadest ranges we accept in one rule - stops "0.0.0.0/0" style accidents.
MIN_PREFIX = {4: 16, 6: 48}
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOST_RE = re.compile(rf"^(\*\.)?({_LABEL}\.)*{_LABEL}$")
_DEFAULT_PORT = {"http": 80, "https": 443}


class ScopeError(ValueError):
    """A scope entry or target string is malformed or unsafe."""


@dataclass(frozen=True)
class Rule:
    kind: Kind
    value: str


@dataclass
class Decision:
    allowed: bool
    reason: str
    ips: list[str] = field(default_factory=list)  # pinned addresses to connect to


def _host(raw: str, allow_wildcard: bool) -> str:
    h = raw.lower().rstrip(".")
    if len(h) > 253 or not _HOST_RE.match(h):
        raise ScopeError(f"not a valid hostname: {raw!r}")
    if h.startswith("*.") and not allow_wildcard:
        raise ScopeError(f"wildcards are only allowed in scope rules: {raw!r}")
    return h


def parse(raw: str, *, rule: bool = True) -> Rule:
    """Classify and normalise one scope entry (rule=True) or target (rule=False)."""
    s = raw.strip()
    if not s or any(c.isspace() or not c.isprintable() for c in s):
        raise ScopeError(f"empty or contains whitespace/control characters: {raw!r}")

    if "://" in s:
        u = urlsplit(s)
        if u.scheme not in _DEFAULT_PORT:
            raise ScopeError(f"only http/https URLs are supported: {raw!r}")
        if u.username or u.password:
            raise ScopeError("credentials in URLs are not allowed")
        try:
            port = u.port
        except ValueError as e:
            raise ScopeError(f"bad port in URL: {raw!r}") from e
        host = u.hostname or ""
        try:
            ip = ipaddress.ip_address(host)
            host = f"[{ip}]" if ip.version == 6 else str(ip)
        except ValueError:
            host = _host(host, allow_wildcard=False)
        netloc = host if port is None else f"{host}:{port}"
        return Rule("url", f"{u.scheme}://{netloc}{u.path or '/'}")

    try:
        return Rule("ip", str(ipaddress.ip_address(s)))
    except ValueError:
        pass
    if "/" in s:
        try:
            net = ipaddress.ip_network(s, strict=False)
        except ValueError as e:
            raise ScopeError(f"not a valid CIDR range: {raw!r}") from e
        if net.prefixlen < MIN_PREFIX[net.version]:
            raise ScopeError(
                f"{net} is too broad (max /{MIN_PREFIX[net.version]} for IPv{net.version})"
            )
        return Rule("cidr", str(net))
    return Rule("domain", _host(s, allow_wildcard=rule))


def parse_ports(spec: str) -> list[tuple[int, int]]:
    """'22,80,8000-8100' -> [(22,22),(80,80),(8000,8100)]. Empty spec = any port."""
    ranges: list[tuple[int, int]] = []
    for part in filter(None, (p.strip() for p in spec.split(","))):
        lo_s, _, hi_s = part.partition("-")
        if not lo_s.isdigit() or (hi_s and not hi_s.isdigit()):
            raise ScopeError(f"bad port entry: {part!r}")
        lo, hi = int(lo_s), int(hi_s or lo_s)
        if not 1 <= lo <= hi <= 65535:
            raise ScopeError(f"port out of range: {part!r}")
        ranges.append((lo, hi))
    return ranges


def resolve_host(name: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(name, None)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({str(info[4][0]) for info in infos})


def _ip_in(ip: IP, rules: Iterable[Rule]) -> bool:
    for r in rules:
        if r.kind == "ip" and ip == ipaddress.ip_address(r.value):
            return True
        if r.kind == "cidr" and ip in ipaddress.ip_network(r.value):
            return True
    return False


def _name_in(host: str, rules: Iterable[Rule]) -> bool:
    for r in rules:
        if r.kind != "domain":
            continue
        if r.value.startswith("*."):
            if host.endswith(r.value[1:]):  # "*.x.com" matches "a.x.com", not "x.com"
                return True
        elif host == r.value:
            return True
    return False


def _check_host(host: str, rules: list[Rule], resolve: Resolver) -> Decision:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if _ip_in(ip, rules):
            return Decision(True, f"{ip} is in scope", [str(ip)])
        return Decision(False, f"{ip} is not in scope")

    ips = resolve(host)
    if not ips:
        return Decision(False, f"{host} does not resolve")
    named = _name_in(host, rules)
    for raw_ip in ips:
        addr = ipaddress.ip_address(raw_ip)
        if _ip_in(addr, rules):
            continue
        if not named:
            return Decision(False, f"{host} resolves to {addr}, which is not in scope")
        if not addr.is_global:
            return Decision(
                False,
                f"{host} resolves to internal address {addr} that is not in scope "
                "(possible DNS rebinding) - add the IP to scope if intended",
            )
    return Decision(True, f"{host} is in scope -> {', '.join(ips)}", ips)


def check(
    rules: list[Rule],
    target: str,
    *,
    port: int | None = None,
    allowed_ports: str = "",
    resolve: Resolver = resolve_host,
) -> Decision:
    """Decide whether `target` (ip, cidr, hostname or URL) may be tested."""
    try:
        t = parse(target, rule=False)
    except ScopeError as e:
        return Decision(False, str(e))

    if t.kind == "url":
        u = urlsplit(t.value)
        port = u.port or _DEFAULT_PORT[u.scheme]
    ports = parse_ports(allowed_ports)
    if port is not None and ports and not any(lo <= port <= hi for lo, hi in ports):
        return Decision(False, f"port {port} is not in the allowed ports ({allowed_ports})")

    if t.kind == "cidr":
        net = ipaddress.ip_network(t.value)
        for r in rules:
            if r.kind == "cidr":
                rnet = ipaddress.ip_network(r.value)
                if net.version == rnet.version and net.subnet_of(rnet):  # type: ignore[arg-type]
                    return Decision(True, f"{net} is inside {rnet}", [str(net)])
        return Decision(False, f"{net} is not fully inside any in-scope range")

    if t.kind == "url":
        u = urlsplit(t.value)
        host = u.hostname or ""
        for r in rules:
            if r.kind == "url":
                ru = urlsplit(r.value)
                same_origin = (ru.scheme, ru.hostname, ru.port or _DEFAULT_PORT[ru.scheme]) == (
                    u.scheme,
                    host,
                    port,
                )
                base = ru.path.rstrip("/")
                in_path = u.path == ru.path or u.path.startswith(base + "/")
                if same_origin and in_path:
                    # URL rule names this host explicitly; still pin and rebinding-check it.
                    kind: Kind = "domain"
                    try:
                        ipaddress.ip_address(host)
                        kind = "ip"
                    except ValueError:
                        pass
                    return _check_host(host, [*rules, Rule(kind, host)], resolve)
        return _check_host(host, rules, resolve)

    return _check_host(t.value, rules, resolve)
