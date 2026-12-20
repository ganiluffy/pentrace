"""OS detection and external tool detection (Kali Linux).

Tools are described by plugins (pentrace/tools/*/plugin.yaml). Nothing is ever installed
automatically - we only detect and print install hints (install.sh installs them, with consent).
"""

import importlib.util
import platform
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from importlib import metadata

from pentrace import __version__, tools
from pentrace.tools import Plugin


@dataclass(frozen=True)
class OSInfo:
    family: str  # kali | linux | other
    pretty: str


def detect_os() -> OSInfo:
    if sys.platform.startswith("linux"):
        try:
            rel = platform.freedesktop_os_release()
        except OSError:
            return OSInfo("linux", "Linux")
        ids = f"{rel.get('ID', '')} {rel.get('ID_LIKE', '')}".lower().split()
        return OSInfo("kali" if "kali" in ids else "linux", rel.get("PRETTY_NAME", "Linux"))
    return OSInfo("other", platform.platform())


@dataclass(frozen=True)
class ToolStatus:
    spec: Plugin
    path: str | None
    version: str | None  # short version, or the error text when broken
    working: bool = False  # version command exited 0 (or not runnable by design, e.g. GUI)

    @property
    def installed(self) -> bool:
        return self.path is not None and self.working

    @property
    def broken(self) -> bool:
        """Found on PATH but does not run (e.g. a leftover wrapper script)."""
        return self.path is not None and not self.working


def find_executable(spec: Plugin) -> str | None:
    return next((found for exe in spec.exes if (found := shutil.which(exe))), None)


def tool_version(path: str, args: list[str], timeout: int = 15) -> tuple[bool, str | None]:
    """Run the version command. Returns (exited 0, first non-empty output line)."""
    try:
        out = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)[:80]
    first = next(
        (ln.strip()[:80] for ln in (out.stdout + "\n" + out.stderr).splitlines() if ln.strip()),
        None,
    )
    return out.returncode == 0, first


def detect_tool(spec: Plugin) -> ToolStatus:
    if spec.driver:  # built into PENTRACE; may need an optional Python package
        if spec.python_module and importlib.util.find_spec(spec.python_module) is None:
            return ToolStatus(spec, None, None)
        try:
            version = metadata.version(spec.python_module) if spec.python_module else __version__
        except metadata.PackageNotFoundError:
            version = "?"
        return ToolStatus(spec, sys.executable, version, True)
    path = find_executable(spec)
    if path is None:
        return ToolStatus(spec, None, None)
    if not spec.version_args:  # GUI apps: presence is all we check
        return ToolStatus(spec, path, None, True)
    ok, raw = tool_version(path, spec.version_args, spec.version_timeout)
    return ToolStatus(spec, path, spec.short_version(raw) if ok else raw, ok)


def detect_all(plugins: tuple[Plugin, ...] | None = None) -> list[ToolStatus]:
    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(detect_tool, plugins or tools.load_all()))


def install_hint(spec: Plugin) -> str:
    return f"sudo apt install {spec.apt}" if spec.apt else f"see {spec.url}"
