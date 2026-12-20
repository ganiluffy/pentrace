"""Settings: environment variables (PENTRACE_*) and an optional .env file."""

import os
from pathlib import Path
from typing import Literal, cast

from pydantic_settings import BaseSettings, SettingsConfigDict


def default_home() -> Path:
    """Per-user data directory: ~/.local/share/pentrace (or $XDG_DATA_HOME/pentrace)."""
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "share") / "pentrace"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PENTRACE_", env_file=".env", extra="ignore")

    home: Path = default_home()
    mode: Literal["learning", "expert"] = "learning"
    ai_model: str = "claude-opus-5-5"  # PENTRACE_AI_MODEL

    @property
    def db_path(self) -> Path:
        return self.home / "pentrace.db"

    @property
    def active_file(self) -> Path:
        return self.home / "active_assessment"


Mode = Literal["learning", "expert"]


def get_settings() -> Settings:
    """Settings with the mode saved by `pentrace mode` (PENTRACE_MODE env var wins)."""
    s = Settings()
    s.home.mkdir(parents=True, exist_ok=True)
    mode_file = s.home / "mode"
    if "PENTRACE_MODE" not in os.environ and mode_file.exists():
        saved = mode_file.read_text(encoding="utf-8").strip()
        if saved in ("learning", "expert"):
            s.mode = cast(Mode, saved)
    return s


def save_mode(s: Settings, mode: Mode) -> None:
    (s.home / "mode").write_text(mode, encoding="utf-8")
    s.mode = mode
