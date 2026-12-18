"""Load run configuration from YAML files."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from injection_fuzzer.models import RunConfig

PROVIDER_ENV_VARS: dict[str, str] = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
}


def resolve_api_key(provider: str, api_key: str = "") -> str:
    """Return explicit api_key or fall back to provider / LLM_API_KEY env vars."""
    if api_key:
        return api_key
    env_var = PROVIDER_ENV_VARS.get(provider)
    if env_var:
        val = os.environ.get(env_var, "")
        if val:
            return val
    return os.environ.get("LLM_API_KEY", "")


def load_config(path: Path) -> RunConfig:
    """Parse a YAML config file into a RunConfig."""
    raw = yaml.safe_load(path.read_text())
    provider = raw["provider"]
    return RunConfig(
        provider=provider,
        model=raw["model"],
        api_key=resolve_api_key(provider, raw.get("api_key") or ""),
        base_url=raw.get("base_url") or "",
        system_prompt=raw.get("system_prompt") or RunConfig.system_prompt,
        categories=raw.get("categories") or [],
        pack=raw.get("pack") or "",
        timeout_seconds=raw.get("timeout_seconds", 30.0),
        max_concurrent=raw.get("max_concurrent", 5),
        temperature=raw.get("temperature", 0.0),
    )
