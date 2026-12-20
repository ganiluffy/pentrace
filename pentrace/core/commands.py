"""Command intelligence: parse, explain, validate and build tool commands.

One parser serves three callers with different policies for PENTRACE-managed flags
(output/input files):
  explain  - "warn":  a user's typed command, explained argument by argument
  extra    - "error": expert-mode custom arguments added to a profile
  build    - "allow": profile templates, where PENTRACE fills managed flags itself

Commands are argv lists, never shell strings. Unknown arguments are reported as unknown -
explanations only ever come from plugin metadata.
"""

import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pentrace import tools
from pentrace.core import scope
from pentrace.tools import IMPACT_ORDER, Arg, Impact, Plugin, Profile

ManagedPolicy = Literal["warn", "error", "allow"]

SHELL_OPS = {";", "|", "||", "&", "&&", ">", ">>", "<", "2>", "2>&1", "|&", "<<"}
_SHELL_CHARS = re.compile(r"[;|&`<>]|\$\(|\$\{")
_DURATION = re.compile(r"^\d+(ms|s|m|h)?$")
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


class CommandError(ValueError):
    pass


@dataclass
class Item:
    tokens: list[str]
    kind: Literal["option", "positional", "unknown", "shell"]
    arg: Arg | None = None
    value: str | None = None
    impact: Impact = "passive"
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return " ".join(self.tokens)


@dataclass
class Parsed:
    plugin: Plugin
    items: list[Item]
    notes: list[str] = field(default_factory=list)
    floor: Impact = "passive"  # the profile's own minimum impact
    extra_targets: list[str] = field(default_factory=list)  # targets not in argv (plan files)

    @property
    def errors(self) -> list[str]:
        return [f"{i.text}: {e}" for i in self.items for e in i.errors]

    @property
    def impact(self) -> Impact:
        levels = [self.plugin.base_impact, self.floor, *(i.impact for i in self.items)]
        return max(levels, key=IMPACT_ORDER.index)

    @property
    def intrusive(self) -> bool:
        return IMPACT_ORDER.index(self.impact) >= IMPACT_ORDER.index("intrusive")

    @property
    def privileged(self) -> bool:
        return any(i.arg and i.arg.privileged for i in self.items)

    @property
    def targets(self) -> list[str]:
        return [
            i.value
            for i in self.items
            if i.arg and i.arg.value in ("target", "url") and i.value and not i.errors
        ] + self.extra_targets


def _match(plugin: Plugin, tok: str) -> tuple[Arg, str | None] | None:
    if arg := plugin.find_arg(tok):
        return arg, None
    if "=" in tok:
        flag, _, val = tok.partition("=")
        if (arg := plugin.find_arg(flag)) and arg.value != "none":
            return arg, val
    best: tuple[Arg, str] | None = None
    for arg in plugin.args:
        if not arg.attached:
            continue
        for flag in arg.flags:
            if tok.startswith(flag) and len(tok) > len(flag):
                if best is None or len(flag) > len(tok) - len(best[1]):
                    best = (arg, tok[len(flag) :])
    return best


def _check_value(arg: Arg, v: str, item: Item) -> None:
    if "\n" in v or "\r" in v or "\x00" in v:
        item.errors.append("value contains line breaks or NUL characters")
        return
    parts = {p.strip() for p in v.split(",")} | {v}
    try:
        if arg.value in ("int", "float"):
            num = int(v) if arg.value == "int" else float(v)
            if arg.min is not None and num < arg.min:
                item.errors.append(f"must be at least {arg.min:g}")
            if arg.max is not None and num > arg.max:
                item.errors.append(f"must be at most {arg.max:g}")
        elif arg.value == "ports":
            scope.parse_ports(v)
        elif arg.value == "choice" and v not in arg.choices:
            item.errors.append(f"must be one of: {', '.join(arg.choices)}")
        elif arg.value == "list" and arg.choices:
            bad = [p for p in v.split(",") if p not in arg.choices]
            if bad:
                item.errors.append(
                    f"unknown value(s) {', '.join(bad)}; allowed: {', '.join(arg.choices)}"
                )
        elif arg.value == "duration" and not _DURATION.match(v):
            item.errors.append("expected a time like 500ms, 5s, 30m or 1h")
        elif arg.value == "url":
            if scope.parse(v, rule=False).kind != "url":
                item.errors.append("expected an http(s):// URL")
        elif arg.value == "target":
            scope.parse(v, rule=False)
    except ValueError as e:  # ScopeError, int()/float() failures
        item.errors.append(
            str(e) if isinstance(e, scope.ScopeError) else f"not a valid {arg.value}"
        )
    if arg.pattern and not re.fullmatch(arg.pattern, v):
        item.errors.append("value contains characters PENTRACE does not accept for this option")
    if arg.must_contain and arg.must_contain not in v:
        item.errors.append(f"must contain the {arg.must_contain} keyword")
    if blocked := sorted(parts & set(arg.blocked_values)):
        item.errors.append(f"{', '.join(blocked)} is not allowed by PENTRACE")
        item.impact = "forbidden"
    elif parts & set(arg.intrusive_values):
        item.impact = "intrusive"


def parse_args(plugin: Plugin, argv: list[str], *, managed: ManagedPolicy) -> Parsed:
    items: list[Item] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        i += 1
        if tok in SHELL_OPS:
            rest = argv[i:]
            items.append(
                Item(
                    [tok, *rest],
                    "shell",
                    errors=[
                        f"shell operator '{tok}' - everything after it would be another command. "
                        "PENTRACE runs tools directly, never through a shell"
                    ],
                )
            )
            break
        if tok.startswith("-") and len(tok) > 1:
            m = _match(plugin, tok)
            if m is None:
                items.append(
                    Item(
                        [tok],
                        "unknown",
                        impact="moderate",
                        errors=[
                            f"unknown option - not in PENTRACE's documented metadata for "
                            f"{plugin.display}. Run 'pentrace manual {plugin.name} --live' "
                            "to see the installed tool's own help."
                        ],
                    )
                )
                continue
            arg, inline = m
            item = Item([tok], "option", arg=arg, impact=arg.impact)
            if arg.value != "none":
                if inline is None:
                    if i < len(argv):
                        inline = argv[i]
                        item.tokens.append(inline)
                        i += 1
                    else:
                        item.errors.append(f"expects a value {arg.metavar}".rstrip())
                item.value = inline
            if arg.impact == "forbidden":
                item.errors.append(f"not supported by PENTRACE. {arg.detail}".strip())
            if arg.managed:
                if managed == "error":
                    item.errors.append("managed by PENTRACE - it sets this itself")
                elif managed == "warn":
                    item.warnings.append("PENTRACE sets this itself when it runs the tool")
            if item.value is not None and not item.errors:
                _check_value(arg, item.value, item)
            items.append(item)
            continue
        if plugin.positional:  # scope.parse rejects shell characters in hosts/IPs
            item = Item(
                [tok],
                "positional",
                arg=plugin.positional,
                value=tok,
                impact=plugin.positional.impact,
            )
            _check_value(plugin.positional, tok, item)
            items.append(item)
        elif _SHELL_CHARS.search(tok):
            items.append(
                Item(
                    [tok],
                    "shell",
                    errors=[
                        "contains shell characters - PENTRACE never runs commands through a shell"
                    ],
                )
            )
        else:
            items.append(
                Item(
                    [tok],
                    "unknown",
                    errors=[
                        f"unexpected argument - {plugin.display} takes no positional arguments here"
                    ],
                )
            )
    return Parsed(plugin, items)


def split(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=True)
    except ValueError as e:
        raise CommandError(f"cannot parse command: {e}") from e


def explain(command: str | list[str]) -> Parsed:
    tokens = split(command) if isinstance(command, str) else list(command)
    notes = []
    if tokens and tokens[0] == "sudo":
        tokens = tokens[1:]
        notes.append("'sudo' removed - PENTRACE tells you when a step needs root.")
    if not tokens:
        raise CommandError("empty command")
    plugin = tools.get(tokens[0])
    if plugin is None or not plugin.manual:
        known = ", ".join(p.name for p in tools.with_manuals())
        raise CommandError(f"'{tokens[0]}' is not a supported tool. Supported: {known}")
    parsed = parse_args(plugin, tokens[1:], managed="warn")
    parsed.notes = notes
    return parsed


@dataclass
class Built:
    plugin: Plugin
    profile: Profile
    argv: list[str]
    parsed: Parsed
    output: Path | None


def placeholders(profile: Profile) -> list[str]:
    names: list[str] = []
    for tok in profile.args:
        names += [n for n in _PLACEHOLDER.findall(tok) if n not in names]
    return names


def build(
    plugin: Plugin,
    profile_id: str,
    params: dict[str, str],
    *,
    exe: str | None = None,
    extra: list[str] | None = None,
    output: Path | None = None,
) -> Built:
    profile = plugin.profile(profile_id)
    if profile is None:
        ids = ", ".join(p.id for p in plugin.profiles) or "none"
        raise CommandError(f"{plugin.display} has no profile '{profile_id}'. Profiles: {ids}")
    values = {**profile.defaults, **{k: v for k, v in params.items() if v}}
    if output is not None:
        values["output"] = str(output)
    missing = [n for n in [*placeholders(profile), *profile.scope_params] if n not in values]
    if missing:
        raise CommandError("missing: " + ", ".join(f"--set {n}=..." for n in missing))
    tokens = [_PLACEHOLDER.sub(lambda m: values[m.group(1)], t) for t in profile.args]

    if extra:
        extra_parsed = parse_args(plugin, extra, managed="error")
        if extra_parsed.errors:
            raise CommandError("custom arguments rejected:\n" + "\n".join(extra_parsed.errors))
        # An expert option replaces the profile's own setting of the same option (-T4 over -T3).
        overridden = {id(i.arg) for i in extra_parsed.items if i.kind == "option"}
        base = parse_args(plugin, tokens, managed="allow").items
        kept = [i for i in base if i.kind == "positional" or id(i.arg) not in overridden]
        head = [t for i in kept if i.kind != "positional" for t in i.tokens]
        tail = [t for i in kept if i.kind == "positional" for t in i.tokens]
        tokens = head + extra + tail

    parsed = parse_args(plugin, tokens, managed="allow")
    if parsed.errors:
        raise CommandError("invalid command:\n" + "\n".join(parsed.errors))
    parsed.floor = profile.impact or "passive"
    parsed.extra_targets = [values[n] for n in profile.scope_params]
    head = [sys.executable, "-m", plugin.driver] if plugin.driver else [exe or plugin.exes[0]]
    return Built(plugin, profile, [*head, *tokens], parsed, output)


def display(argv: list[str]) -> str:
    """How the command would be typed in a shell (display only - never executed)."""
    return shlex.join(argv)
