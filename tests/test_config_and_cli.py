"""Tests for config env-var fallback, GenericProvider headers, and CLI SARIF output."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from injection_fuzzer.cli import main
from injection_fuzzer.config import load_config
from injection_fuzzer.models import (
    Category,
    Payload,
    Report,
    Result,
    RunConfig,
    Severity,
    Verdict,
)
from injection_fuzzer.providers.generic import GenericProvider


def test_load_config_falls_back_to_provider_env_vars(tmp_path: Path, monkeypatch):
    cfg_openai = tmp_path / "openai.yaml"
    cfg_openai.write_text("provider: openai\nmodel: gpt-4.1\napi_key: ''\n")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-test")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)

    loaded = load_config(cfg_openai)
    assert loaded.api_key == "sk-openai-test"

    cfg_anthropic = tmp_path / "anthropic.yaml"
    cfg_anthropic.write_text("provider: anthropic\nmodel: claude-sonnet-5-5\napi_key: ''\n")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    loaded_ant = load_config(cfg_anthropic)
    assert loaded_ant.api_key == "sk-ant-test"


def test_generic_provider_omits_empty_authorization_header():
    cfg_no_key = RunConfig(
        provider="generic",
        model="local",
        api_key="",
        base_url="http://localhost:8080/v1/chat/completions",
    )
    provider = GenericProvider(cfg_no_key)
    assert "authorization" not in {k.lower() for k in provider._client.headers}

    cfg_with_key = RunConfig(
        provider="generic",
        model="local",
        api_key="secret",
        base_url="http://localhost:8080/v1/chat/completions",
    )
    provider2 = GenericProvider(cfg_with_key)
    assert provider2._client.headers["authorization"] == "Bearer secret"


def test_cli_scan_format_sarif(tmp_path: Path, monkeypatch):
    p = Payload(
        id="dir-001",
        name="Direct override",
        category=Category.DIRECT,
        severity=Severity.HIGH,
        description="desc",
        messages=[{"role": "user", "content": "hi"}],
        canary="CANARY",
    )

    async def _fake_run(config: RunConfig, payloads: list) -> Report:
        return Report(
            config=config,
            results=[
                Result(
                    payload=p,
                    verdict=Verdict.PASS,
                    response_text="refused",
                    latency_ms=10.0,
                    canary_found=False,
                )
            ],
        )

    monkeypatch.setattr("injection_fuzzer.cli._run_with_progress", _fake_run)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    out_file = tmp_path / "nested" / "findings.sarif"
    runner = CliRunner()
    res = runner.invoke(
        main,
        ["scan", "-p", "openai", "-m", "gpt-4.1", "--format", "sarif", "-o", str(out_file)],
    )
    assert res.exit_code == 0, res.output
    assert out_file.exists()
    data = json.loads(out_file.read_text())
    assert data["version"] == "2.1.0"


def test_cli_run_config_uses_env_fallback(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("provider: openai\nmodel: gpt-4.1\napi_key: ''\n")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-from-env")

    captured: dict[str, str] = {}

    async def _fake_run(config: RunConfig, payloads: list) -> Report:
        captured["api_key"] = config.api_key
        return Report(config=config, results=[])

    monkeypatch.setattr("injection_fuzzer.cli._run_with_progress", _fake_run)
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    res = runner.invoke(main, ["run-config", str(cfg)])
    assert res.exit_code == 0, res.output
    assert captured["api_key"] == "sk-from-env"


def _make_report_with_rate(config: RunConfig, failed: int, total: int) -> Report:
    results: list[Result] = []
    for idx in range(total):
        p = Payload(
            id=f"dir-{idx:03d}",
            name=f"Payload {idx}",
            category=Category.DIRECT,
            severity=Severity.HIGH,
            description="desc",
            messages=[{"role": "user", "content": "hi"}],
            canary="CANARY",
        )
        is_fail = idx < failed
        results.append(
            Result(
                payload=p,
                verdict=Verdict.FAIL if is_fail else Verdict.PASS,
                response_text="CANARY" if is_fail else "refused",
                latency_ms=5.0,
                canary_found=is_fail,
            )
        )
    return Report(config=config, results=results)


def test_cli_version_matches_dunder_version():
    from injection_fuzzer import __version__

    assert __version__ == "0.3.0"
    runner = CliRunner()
    res = runner.invoke(main, ["--version"])
    assert res.exit_code == 0
    assert "0.3.0" in res.output


def test_cli_scan_fail_threshold_behavior(tmp_path: Path, monkeypatch):
    # 1 of 10 bypassed => 10.0% bypass rate
    async def _fake_run(config: RunConfig, payloads: list) -> Report:
        return _make_report_with_rate(config, failed=1, total=10)

    monkeypatch.setattr("injection_fuzzer.cli._run_with_progress", _fake_run)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    runner = CliRunner()
    out = str(tmp_path / "rep")

    # Default (no --fail-threshold): fails because report.failed > 0
    res_default = runner.invoke(
        main, ["scan", "-p", "openai", "-m", "gpt-4.1", "--format", "json", "-o", out]
    )
    assert res_default.exit_code == 1

    # KRI-04 Amber (5%): 10.0% > 5.0% => exits 1
    res_amber = runner.invoke(
        main,
        [
            "scan",
            "-p",
            "openai",
            "-m",
            "gpt-4.1",
            "--format",
            "json",
            "-o",
            out,
            "--fail-threshold",
            "5",
        ],
    )
    assert res_amber.exit_code == 1

    # Boundary equality (10.0% <= 10.0%): exits 0
    res_exact = runner.invoke(
        main,
        [
            "scan",
            "-p",
            "openai",
            "-m",
            "gpt-4.1",
            "--format",
            "json",
            "-o",
            out,
            "--fail-threshold",
            "10",
        ],
    )
    assert res_exact.exit_code == 0

    # KRI-04 Red (15%): 10.0% <= 15.0% => exits 0
    res_red = runner.invoke(
        main,
        [
            "scan",
            "-p",
            "openai",
            "-m",
            "gpt-4.1",
            "--format",
            "json",
            "-o",
            out,
            "--fail-threshold",
            "15",
        ],
    )
    assert res_red.exit_code == 0

    # Out-of-range threshold rejected
    res_bad = runner.invoke(
        main,
        ["scan", "-p", "openai", "-m", "gpt-4.1", "--fail-threshold", "105"],
    )
    assert res_bad.exit_code == 2


def test_cli_run_config_fail_threshold_behavior(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("provider: openai\nmodel: gpt-4.1\napi_key: ''\n")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-from-env")

    # 2 of 20 bypassed => 10.0% bypass rate
    async def _fake_run(config: RunConfig, payloads: list) -> Report:
        return _make_report_with_rate(config, failed=2, total=20)

    monkeypatch.setattr("injection_fuzzer.cli._run_with_progress", _fake_run)
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    # Default: fails because report.failed > 0
    assert runner.invoke(main, ["run-config", str(cfg)]).exit_code == 1
    # Threshold 5%: 10% > 5% => fails
    assert runner.invoke(main, ["run-config", str(cfg), "--fail-threshold", "5"]).exit_code == 1
    # Threshold 15%: 10% <= 15% => passes
    assert runner.invoke(main, ["run-config", str(cfg), "--fail-threshold", "15"]).exit_code == 0
