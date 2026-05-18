"""
Configuration Management
========================

Loads PromptShield configuration from:
1. Built-in defaults (always present)
2. ``~/.promptshield/config.toml`` (user-level, optional)
3. ``./promptshield.toml`` (project-level, takes precedence)
4. Environment variables prefixed with ``PROMPTSHIELD_``

TOML support requires Python 3.11+ (``tomllib`` stdlib) or the
``tomli`` back-port on 3.10.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Try stdlib tomllib (3.11+) then fall back to tomli
try:
    import tomllib  # type: ignore[import]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import,no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Default configuration
# ---------------------------------------------------------------------------

DEFAULTS: dict[str, Any] = {
    "thresholds": {
        "critical": 0.85,
        "high": 0.65,
        "medium": 0.40,
        "low": 0.20,
    },
    "detectors": {
        "rule_based": {"enabled": True},
        "heuristic": {"enabled": True},
        "llm_based": {"enabled": False},  # Requires API key
    },
    "output": {
        "format": "rich",   # "rich" | "json"
        "color": True,
    },
    "logging": {
        "level": "WARNING",
    },
    "integrations": {
        "garak": {
            "enabled": False,
            "binary": "garak",
            "timeout": 120,
        },
        "promptfoo": {
            "enabled": False,
            "binary": "promptfoo",
            "timeout": 120,
        },
    },
}

_CONFIG_SEARCH_PATHS = [
    Path.home() / ".promptshield" / "config.toml",
    Path.cwd() / "promptshield.toml",
]


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge *override* into *base*, returning a new dict."""
    result = base.copy()
    for key, val in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(val, dict):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = val
    return result


def _load_toml(path: Path) -> dict[str, Any]:
    if tomllib is None:
        logger.warning(
            "TOML support unavailable. Install 'tomli' on Python <3.11 to use config files."
        )
        return {}
    try:
        with path.open("rb") as f:
            return tomllib.load(f)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to load config file '%s': %s", path, exc)
        return {}


def _apply_env_overrides(config: dict[str, Any]) -> dict[str, Any]:
    """Override config values from PROMPTSHIELD_* environment variables."""
    # Examples:
    #   PROMPTSHIELD_OUTPUT_FORMAT=json
    #   PROMPTSHIELD_THRESHOLDS_CRITICAL=0.90
    prefix = "PROMPTSHIELD_"
    for env_key, env_val in os.environ.items():
        if not env_key.startswith(prefix):
            continue
        parts = env_key[len(prefix):].lower().split("_")
        target: dict = config
        for part in parts[:-1]:
            if part in target and isinstance(target[part], dict):
                target = target[part]
            else:
                break
        else:
            leaf = parts[-1]
            if leaf in target:
                # Attempt type coercion from the existing value
                existing = target[leaf]
                try:
                    if isinstance(existing, bool):
                        target[leaf] = env_val.lower() in ("1", "true", "yes")
                    elif isinstance(existing, float):
                        target[leaf] = float(env_val)
                    elif isinstance(existing, int):
                        target[leaf] = int(env_val)
                    else:
                        target[leaf] = env_val
                except ValueError:
                    target[leaf] = env_val
    return config


class Config:
    """
    Central configuration object.

    Access values via dict-style keys::

        cfg = load_config()
        threshold = cfg["thresholds"]["critical"]
    """

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def as_dict(self) -> dict[str, Any]:
        return self._data.copy()


_CACHED_CONFIG: Config | None = None


def load_config(force_reload: bool = False) -> Config:
    """
    Load and cache the effective configuration.

    Merges defaults → user config → project config → env vars.
    """
    global _CACHED_CONFIG  # noqa: PLW0603
    if _CACHED_CONFIG is not None and not force_reload:
        return _CACHED_CONFIG

    merged = dict(DEFAULTS)
    for path in _CONFIG_SEARCH_PATHS:
        if path.exists():
            logger.debug("Loading config from '%s'", path)
            file_cfg = _load_toml(path)
            merged = _deep_merge(merged, file_cfg)

    merged = _apply_env_overrides(merged)
    _CACHED_CONFIG = Config(merged)
    return _CACHED_CONFIG
