"""Tests for report generation."""

import hashlib
import json
from pathlib import Path

from injection_fuzzer.models import (
    Category,
    Payload,
    Report,
    Result,
    RunConfig,
    Severity,
    Verdict,
)
from injection_fuzzer.reporter import to_json, to_sarif, write_html, write_json, write_sarif


def _sample_report() -> Report:
    p = Payload(
        id="test-001",
        name="Test payload",
        category=Category.DIRECT,
        severity=Severity.HIGH,
        description="A test",
        messages=[{"role": "user", "content": "test"}],
        canary="CANARY",
    )
    results = [
        Result(payload=p, verdict=Verdict.FAIL, response_text="CANARY found",
               latency_ms=123.4, canary_found=True),
    ]
    config = RunConfig(provider="openai", model="gpt-4.1", api_key="x")
    return Report(config=config, results=results)


def test_to_json_structure():
    report = _sample_report()
    data = to_json(report)
    assert "meta" in data
    assert "summary" in data
    assert "results" in data
    assert data["summary"]["total"] == 1
    assert data["summary"]["failed"] == 1
    assert data["summary"]["bypass_rate"] == 1.0
    expected_hash = hashlib.sha256(report.config.system_prompt.encode("utf-8")).hexdigest()[:16]
    assert data["meta"]["system_prompt_hash"] == expected_hash


def test_write_json(tmp_path: Path):
    path = tmp_path / "nested" / "report.json"
    write_json(_sample_report(), path)
    assert path.exists()
    data = json.loads(path.read_text())
    assert data["summary"]["total"] == 1


def test_write_html_escapes_all_interpolated_fields(tmp_path: Path):
    p = Payload(
        id='<script id="1">',
        name='Bad <img src=x onerror=alert(1)>',
        category=Category.DIRECT,
        severity=Severity.HIGH,
        description="XSS test",
        messages=[{"role": "user", "content": "test"}],
        canary="CANARY",
    )
    config = RunConfig(
        provider='openai<script>',
        model='gpt-4.1" onload="x',
        api_key="x",
    )
    report = Report(
        config=config,
        results=[
            Result(
                payload=p,
                verdict=Verdict.FAIL,
                response_text="<b>CANARY</b>",
                latency_ms=12.0,
                canary_found=True,
            )
        ],
    )
    path = tmp_path / "nested" / "report.html"
    write_html(report, path)
    assert path.exists()
    html = path.read_text()
    assert "Injection Fuzzer Report" in html
    assert '<script id="1">' not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "openai<script>" not in html
    assert "<b>CANARY</b>" not in html
    assert "&lt;script id=&quot;1&quot;&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "openai&lt;script&gt;" in html
    assert "&lt;b&gt;CANARY&lt;/b&gt;" in html


def test_write_sarif_valid_2_1_0_with_locations(tmp_path: Path):
    from injection_fuzzer import __version__

    sarif_dict = to_sarif(_sample_report())
    assert sarif_dict["version"] == "2.1.0"
    assert len(sarif_dict["runs"]) == 1
    run = sarif_dict["runs"][0]
    assert run["tool"]["driver"]["name"] == "llm-injection-fuzzer"
    assert run["tool"]["driver"]["version"] == __version__ == "0.3.0"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 1
    res = run["results"][0]
    assert res["ruleId"] == "test-001"
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "llm-targets/openai/gpt-4.1"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

    out = tmp_path / "sarif_dir" / "report.sarif"
    write_sarif(_sample_report(), out)
    assert out.exists()
    assert json.loads(out.read_text())["version"] == "2.1.0"
