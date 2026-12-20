import pytest

from pentrace.core.scope import Rule, ScopeError, check, parse, parse_ports
from tests.conftest import fake_dns


@pytest.mark.parametrize(
    ("raw", "kind", "value"),
    [
        ("127.0.0.1", "ip", "127.0.0.1"),
        (" 10.0.0.5 ", "ip", "10.0.0.5"),
        ("::1", "ip", "::1"),
        ("192.168.56.10/24", "cidr", "192.168.56.0/24"),
        ("fd00::/64", "cidr", "fd00::/64"),
        ("Juice.LAB.", "domain", "juice.lab"),
        ("*.example.com", "domain", "*.example.com"),
        ("HTTP://Juice.lab:3000", "url", "http://juice.lab:3000/"),
        ("https://10.0.0.5/app", "url", "https://10.0.0.5/app"),
        ("http://[::1]:8080/x", "url", "http://[::1]:8080/x"),
    ],
)
def test_parse_valid(raw, kind, value):
    assert parse(raw) == Rule(kind, value)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "0.0.0.0/0",
        "10.0.0.0/8",
        "::/0",
        "ftp://host/",
        "http://user:pw@host/",
        "http://host:99999/",
        "127.0.0.1;whoami",
        "$(id)",
        "`id`",
        "a&&b",
        "a b",
        "host\nname",
        "-oN/tmp/x",
        "--script=evil",
        "-iL",
        "bad_host.com",
        "x" * 300,
    ],
)
def test_parse_rejects_bad_and_injection(raw):
    with pytest.raises(ScopeError):
        parse(raw)


def test_wildcard_not_allowed_as_target():
    with pytest.raises(ScopeError):
        parse("*.example.com", rule=False)


def test_parse_ports():
    assert parse_ports("22, 80,8000-8100") == [(22, 22), (80, 80), (8000, 8100)]
    assert parse_ports("") == []
    for bad in ("0", "70000", "80-22", "abc", "22;80"):
        with pytest.raises(ScopeError):
            parse_ports(bad)


RULES = [
    Rule("ip", "127.0.0.1"),
    Rule("cidr", "172.20.0.0/24"),
    Rule("domain", "juice.lab"),
    Rule("domain", "*.example.com"),
    Rule("url", "http://app.test:8080/shop"),
]
DNS = fake_dns(
    {
        "juice.lab": ["172.20.0.5"],
        "api.example.com": ["93.184.216.34"],
        "example.com": ["93.184.216.34"],
        "evil.example.com": ["10.0.0.5"],  # rebinding to internal, not in scope
        "lab.internal": ["172.20.0.9"],  # not named in scope but IP is
        "split.internal": ["172.20.0.9", "8.8.8.8"],
        "app.test": ["93.184.216.40"],
    }
)


@pytest.mark.parametrize(
    ("target", "allowed"),
    [
        ("127.0.0.1", True),
        ("127.0.0.2", False),
        ("172.20.0.200", True),
        ("172.20.1.1", False),
        ("8.8.8.8", False),
        ("::1", False),
        ("172.20.0.128/25", True),
        ("172.20.0.0/23", False),
        ("juice.lab", True),
        ("api.example.com", True),
        ("example.com", False),  # wildcard covers subdomains only
        ("evil.example.com", False),  # DNS rebinding defence
        ("lab.internal", True),  # every resolved IP in scope
        ("split.internal", False),  # one resolved IP out of scope
        ("nxdomain.lab", False),
        ("http://juice.lab:3000/login", True),
        ("https://172.20.0.5/", True),
        ("http://app.test:8080/shop/cart", True),
        ("http://app.test:8080/shopping", False),  # path prefix is per segment
        ("http://app.test:9090/shop", False),  # different port
        ("http://8.8.8.8/", False),
        ("127.0.0.1;whoami", False),
    ],
)
def test_check(target, allowed):
    d = check(RULES, target, resolve=DNS)
    assert d.allowed is allowed, d.reason


def test_rebinding_allowed_when_ip_explicitly_in_scope():
    rules = [Rule("domain", "evil.example.com"), Rule("ip", "10.0.0.5")]
    assert check(rules, "evil.example.com", resolve=DNS).allowed


def test_resolved_ips_are_pinned():
    d = check(RULES, "juice.lab", resolve=DNS)
    assert d.ips == ["172.20.0.5"]


def test_allowed_ports():
    assert check(RULES, "127.0.0.1", port=22, allowed_ports="22,80").allowed
    assert not check(RULES, "127.0.0.1", port=23, allowed_ports="22,80").allowed
    assert not check(RULES, "http://juice.lab:3000/", allowed_ports="80,443", resolve=DNS).allowed
    assert check(RULES, "http://juice.lab/", allowed_ports="80,443", resolve=DNS).allowed
