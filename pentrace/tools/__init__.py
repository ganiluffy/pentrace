"""Tool plugins: one folder per tool with a plugin.yaml (metadata, arguments, manual, profiles).

Add a tool by adding a folder - no core changes. Argument metadata is written from each tool's
official documentation; every argument carries its `source`. Nothing here is LLM-generated at
runtime, and unknown arguments are reported as unknown, never guessed.
"""

import re
from functools import cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

Impact = Literal["passive", "low", "moderate", "intrusive", "forbidden"]
IMPACT_ORDER: tuple[Impact, ...] = ("passive", "low", "moderate", "intrusive", "forbidden")
ValueType = Literal[
    "none", "int", "float", "ports", "choice", "list", "text", "duration", "path", "url", "target"
]


class Arg(BaseModel):
    flags: list[str]
    value: ValueType = "none"
    metavar: str = ""
    choices: list[str] = []
    min: float | None = None
    max: float | None = None
    pattern: str | None = None  # regex the whole value must match (text/list)
    must_contain: str | None = None  # e.g. ffuf URLs must contain FUZZ
    attached: bool = False  # value may be glued to the flag: -p22, -T4
    summary: str
    detail: str = ""
    impact: Impact = "low"
    managed: bool = False  # set by PENTRACE only (output/input files) - never by users
    privileged: bool = False  # needs root
    blocked_values: list[str] = []  # value items that are forbidden (e.g. nuclei tag "dos")
    intrusive_values: list[str] = []  # value items that make the command intrusive
    source: str

    @property
    def label(self) -> str:
        return ", ".join(self.flags)


class Example(BaseModel):
    cmd: str
    note: str


class Manual(BaseModel):
    overview: str
    purpose: str
    syntax: str
    install: str = ""  # how to install it on Kali
    output: str = ""
    interpretation: str = ""
    troubleshooting: list[str] = []
    security: str = ""
    related: list[str] = []
    examples: list[Example] = []
    references: list[str] = []


class Profile(BaseModel):
    id: str
    title: str
    description: str
    args: list[str]  # may contain {target} {url} {ports} {output} {rate} {wordlist} {pcap}
    defaults: dict[str, str] = {}
    output_ext: str = "txt"
    next: str = ""  # learning-mode hint: what to do after this step
    impact: Impact | None = None  # minimum impact of this profile (e.g. ZAP active scan)
    scope_params: list[str] = []  # values used outside argv (e.g. in a ZAP plan): scope-checked


class Plugin(BaseModel):
    name: str
    display: str
    category: str
    description: str
    aliases: list[str] = []
    exes: list[str] = []
    version_args: list[str] = []  # empty = never execute (e.g. GUI-only apps)
    version_regex: str | None = None
    version_timeout: int = 15  # seconds; Java tools (ZAP) start slowly, more so the first time
    help_args: list[str] = []  # for `pentrace manual <tool> --live`
    doc_version: str = ""  # tool version the metadata was written against
    url: str = ""
    apt: str | None = None  # Kali package name
    base_impact: Impact = "passive"  # impact of running the tool at all
    capabilities: list[str] = []
    manual: Manual | None = None
    args: list[Arg] = []
    positional: Arg | None = None
    offline: bool = False  # only reads local files (e.g. PCAP analysis), no network target
    driver: str = ""  # Python module PENTRACE runs itself (python -m <driver> ...)
    python_module: str = ""  # import needed by the driver (e.g. playwright); "" = none
    requires_lab: bool = False  # only against assessments marked as an isolated lab
    profiles: list[Profile] = Field(default_factory=list)

    def find_arg(self, flag: str) -> Arg | None:
        return next((a for a in self.args if flag in a.flags), None)

    def profile(self, pid: str) -> Profile | None:
        return next((p for p in self.profiles if p.id == pid), None)

    def short_version(self, raw: str | None) -> str | None:
        if raw and self.version_regex and (m := re.search(self.version_regex, raw)):
            return m.group(1)
        return raw


PLUGIN_DIR = Path(__file__).parent


@cache
def load_all() -> tuple[Plugin, ...]:
    plugins = []
    for f in sorted(PLUGIN_DIR.glob("*/plugin.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
        plugins.append(Plugin.model_validate(data))
    return tuple(plugins)


def get(name: str) -> Plugin | None:
    """Find a plugin by name, alias or executable name (nmap, /usr/bin/nmap, zap.sh...)."""
    key = Path(name.strip().lower()).name
    for ext in (".sh", ".py"):
        key = key.removesuffix(ext)
    for p in load_all():
        names = {p.name, *p.aliases, *(Path(e).stem.lower() for e in p.exes)}
        if key in names:
            return p
    return None


def with_manuals() -> list[Plugin]:
    return [p for p in load_all() if p.manual]
