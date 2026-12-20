import re

import pytest

from pentrace import tools
from pentrace.config import save_mode
from pentrace.core import assessments as svc
from pentrace.core import commands, intel
from pentrace.core.commands import CommandError, build, explain

NMAP = tools.get("nmap")
SAMPLE = {
    "target": "127.0.0.1",
    "url": "http://127.0.0.1:3000/FUZZ",
    "rate": "10",
    "wordlist": "words.txt",
    "plan": "plan.yaml",
    "pcap": "capture.pcap",
}


# ---------- plugin metadata quality


@pytest.mark.parametrize("plugin", tools.load_all(), ids=lambda p: p.name)
def test_plugin_metadata(plugin):
    flags = [f for a in plugin.args for f in a.flags]
    assert len(flags) == len(set(flags)), "duplicate flags"
    for a in plugin.args + ([plugin.positional] if plugin.positional else []):
        assert a.source.startswith("https://"), f"{a.label} has no documentation source"
        assert a.summary
    if plugin.manual:
        assert plugin.manual.references and plugin.manual.examples
        assert plugin.help_args or not plugin.version_args  # --live needs help args


@pytest.mark.parametrize(
    ("plugin", "profile"),
    [(p, pr.id) for p in tools.load_all() for pr in p.profiles],
    ids=lambda x: x if isinstance(x, str) else x.name,
)
def test_every_profile_builds_and_is_never_forbidden(plugin, profile, tmp_path):
    built = build(plugin, profile, SAMPLE, output=tmp_path / "out")
    assert built.parsed.errors == []
    assert built.parsed.impact != "forbidden"


@pytest.mark.parametrize("plugin", tools.with_manuals(), ids=lambda p: p.name)
def test_manual_examples_are_valid(plugin):
    for ex in plugin.manual.examples:
        if ex.cmd.startswith("pentrace"):
            continue
        parsed = explain(re.sub(r"CHANGE_ME", "key", ex.cmd))
        assert parsed.errors == [], (ex.cmd, parsed.errors)


def test_lookup_by_alias_and_exe():
    assert tools.get("/usr/bin/nmap").name == "nmap"
    assert tools.get("/usr/bin/zaproxy").name == "zap"
    assert tools.get("zap.sh").name == "zap"
    assert tools.get("notatool") is None


# ---------- explain


def test_explain_documented_arguments():
    p = explain("nmap -sV -p 22,80,443 192.168.56.10")
    assert p.errors == []
    assert [i.text for i in p.items] == ["-sV", "-p 22,80,443", "192.168.56.10"]
    assert p.items[0].arg.summary.startswith("Service and version")
    assert p.targets == ["192.168.56.10"]
    assert p.impact == "moderate"


@pytest.mark.parametrize(
    ("cmd", "value"),
    [
        ("nmap -p22 x.lab", "22"),
        ("nmap -T4 x.lab", "4"),
        ("nmap --script=safe x.lab", "safe"),
        ("nmap --top-ports 50 x.lab", "50"),
        ("whatweb --log-json=out.json x.lab", "out.json"),
    ],
)
def test_value_forms(cmd, value):
    p = explain(cmd)
    assert p.items[0].value == value
    assert not p.items[0].errors


def test_unknown_option_is_reported_not_guessed():
    p = explain("nmap --made-up-flag 127.0.0.1")
    assert p.items[0].kind == "unknown"
    assert p.items[0].arg is None
    assert "unknown option" in p.errors[0]


def test_shell_operator_ends_command():
    p = explain("nmap -sV 127.0.0.1 ; rm -rf /")
    assert p.items[-1].kind == "shell"
    assert p.items[-1].tokens == [";", "rm", "-rf", "/"]
    assert p.targets == ["127.0.0.1"]


@pytest.mark.parametrize(
    "cmd",
    [
        "nmap '127.0.0.1;id'",
        "nmap '$(whoami)'",
        "nmap '`id`'",
        "nmap 127.0.0.1 && id",
        "nmap 127.0.0.1 | tee x",
        "nmap 127.0.0.1 > out.txt",
        "ffuf -u http://x/FUZZ -w w.txt -x http://evil.com:8080",
        "nmap --script 'safe;id' 127.0.0.1",
        "nmap -p '22\n80' 127.0.0.1",
    ],
)
def test_injection_attempts_rejected(cmd):
    assert explain(cmd).errors


@pytest.mark.parametrize(
    ("cmd", "needle"),
    [
        ("nmap --script exploit 127.0.0.1", "exploit is not allowed"),
        ("nmap -D 1.2.3.4 127.0.0.1", "not supported"),
        ("nuclei -u http://x.lab -tags cve,dos", "dos is not allowed"),
        ("sqlmap -u http://x.lab/?id=1 --dump", "not supported"),
        ("sqlmap -u http://x.lab/?id=1 --risk 3", "3 is not allowed"),
        ("zap.sh -config api.disablekey=true", "not allowed"),
        ("zap.sh -host 0.0.0.0", "characters"),
    ],
)
def test_forbidden_options(cmd, needle):
    p = explain(cmd)
    assert p.impact == "forbidden" or any(needle in e for e in p.errors)
    assert any(needle in e for e in p.errors)


@pytest.mark.parametrize(
    ("cmd", "error"),
    [
        ("nmap -T9 x.lab", "at most 5"),
        ("nmap -p 0-99999 x.lab", "out of range"),
        ("nmap --host-timeout soon x.lab", "time like"),
        ("nuclei -u http://x.lab -s urgent", "unknown value"),
        ("ffuf -u http://x.lab/ -w w.txt", "FUZZ"),
        ("whatweb -a 2 x.lab", "one of"),
        ("nmap -p", "expects a value"),
        ("nmap 0.0.0.0/0", "too broad"),
    ],
)
def test_value_validation(cmd, error):
    assert any(error in e for e in explain(cmd).errors), explain(cmd).errors


def test_intrusive_and_privileged_detection():
    assert explain("nmap -O 127.0.0.1").privileged
    assert explain("nmap -A 127.0.0.1").intrusive
    assert explain("nmap --script vuln 127.0.0.1").intrusive
    assert explain("whatweb -a 3 x.lab").intrusive
    assert not explain("nmap -sT -F 127.0.0.1").intrusive
    assert explain("sqlmap -u http://x.lab/?id=1 --batch").intrusive  # tool-level impact


def test_managed_flags_warn_in_explain():
    p = explain("nmap -oX out.xml 127.0.0.1")
    assert p.errors == [] and "PENTRACE sets this" in p.items[0].warnings[0]


def test_sudo_stripped_and_unknown_tool():
    assert explain("sudo nmap -sn 127.0.0.1").notes
    with pytest.raises(CommandError, match="not a supported tool"):
        explain("rm -rf /")
    with pytest.raises(CommandError):
        explain("")
    with pytest.raises(CommandError, match="cannot parse"):
        explain("nmap 'unterminated")


# ---------- build


def test_build_profile(tmp_path):
    b = build(
        NMAP, "services", {"target": "127.0.0.1"}, exe="/usr/bin/nmap", output=tmp_path / "x.xml"
    )
    assert b.argv[0] == "/usr/bin/nmap"
    assert b.argv[-1] == "127.0.0.1"
    assert "22,80,443" in b.argv  # profile default
    assert str(tmp_path / "x.xml") in b.argv


def test_build_missing_params_and_unknown_profile(tmp_path):
    with pytest.raises(CommandError, match="--set target"):
        build(NMAP, "quick", {}, output=tmp_path / "x")
    with pytest.raises(CommandError, match="no profile"):
        build(NMAP, "nope", {})


def test_build_rejects_bad_parameter_values(tmp_path):
    with pytest.raises(CommandError, match="too broad"):
        build(NMAP, "quick", {"target": "10.0.0.0/8"}, output=tmp_path / "x")
    with pytest.raises(CommandError):
        build(NMAP, "services", {"target": "127.0.0.1", "ports": "22;id"}, output=tmp_path / "x")


def test_expert_args_override_and_validation(tmp_path):
    b = build(
        NMAP, "quick", {"target": "127.0.0.1"}, extra=["-T4", "--reason"], output=tmp_path / "x"
    )
    assert "-T4" in b.argv and "-T3" not in b.argv
    assert b.argv.index("--reason") < b.argv.index("127.0.0.1")
    for bad in (["-iL", "t.txt"], ["-oN", "x"], ["-D", "1.1.1.1"], ["--bogus"], [";", "id"]):
        with pytest.raises(CommandError, match="rejected"):
            build(NMAP, "quick", {"target": "127.0.0.1"}, extra=bad, output=tmp_path / "x")


def test_display_quotes_for_platform():
    out = commands.display(["nmap", "-oX", "C:/a b/x.xml", "127.0.0.1"])
    assert '"C:/a b/x.xml"' in out or "'C:/a b/x.xml'" in out


# ---------- intel service (scope, authorization, audit)


def _assessment(session, settings, **kw):
    data = {"name": "Lab", "organization": "o", "authorized_by": "t", "targets": ["127.0.0.1"]} | kw
    a = svc.create(session, svc.AssessmentIn(**data))
    svc.set_active(settings, a)
    return a


def test_preview_in_scope(session, settings):
    _assessment(session, settings)
    pv = intel.preview(session, settings, NMAP, "quick", {"target": "127.0.0.1"})
    assert pv.decisions["127.0.0.1"].allowed and pv.auth_error is None
    assert "-oX" in pv.built.argv and str(settings.home / "evidence") in " ".join(pv.built.argv)
    log = svc.recent_audit(session, 2)
    assert {r.action for r in log} == {"command.preview", "scope.check"}


def test_preview_out_of_scope_and_unauthorized(session, settings):
    _assessment(session, settings)
    pv = intel.preview(session, settings, NMAP, "quick", {"target": "8.8.8.8"})
    assert not pv.decisions["8.8.8.8"].allowed and not pv.runnable
    pv = intel.preview(session, settings, NMAP, "os", {"target": "127.0.0.1"})
    assert "intrusive" in pv.auth_error


def test_preview_uses_assessment_rate_limit(session, settings):
    _assessment(session, settings, rate_limit=7)
    nuclei = tools.get("nuclei")
    pv = intel.preview(session, settings, nuclei, "safe", {"target": "http://127.0.0.1/"})
    i = pv.built.argv.index("-rl")
    assert pv.built.argv[i + 1] == "7"


def test_custom_args_need_expert_mode(session, settings):
    _assessment(session, settings)
    with pytest.raises(CommandError, match="expert mode"):
        intel.preview(session, settings, NMAP, "quick", {"target": "127.0.0.1"}, ["-T4"])
    save_mode(settings, "expert")
    pv = intel.preview(session, settings, NMAP, "quick", {"target": "127.0.0.1"}, ["-T4"])
    assert "-T4" in pv.built.argv


def test_explain_checks_scope_when_assessment_active(session, settings):
    assert intel.explain(session, settings, "nmap 127.0.0.1").decisions is None
    _assessment(session, settings)
    ex = intel.explain(session, settings, "nmap 127.0.0.1 8.8.8.8")
    assert ex.decisions["127.0.0.1"].allowed and not ex.decisions["8.8.8.8"].allowed
