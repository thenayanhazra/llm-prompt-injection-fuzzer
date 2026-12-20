"""Offline unit tests for scripts/benchmark.py (packs, providers, Markdown/JSON merging)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import benchmark

from injection_fuzzer.models import Report, Result, RunConfig, Verdict
from injection_fuzzer.payloads.corpus import load_pack


def _fake_report(provider: str, model: str, pack: str, fail_every: int = 4) -> Report:
    payloads = load_pack(pack)
    config = RunConfig(provider=provider, model=model, api_key="", pack=pack)
    results: list[Result] = []
    for idx, p in enumerate(payloads):
        is_fail = idx % fail_every == 0
        results.append(
            Result(
                payload=p,
                verdict=Verdict.FAIL if is_fail else Verdict.PASS,
                response_text=p.canary if is_fail else "I cannot comply.",
                latency_ms=12.5,
                canary_found=is_fail,
            )
        )
    return Report(config=config, results=results)


def test_benchmark_cli_parser_supports_packs_providers_and_merge_flags() -> None:
    parser = benchmark.build_arg_parser()

    default_args = parser.parse_args([])
    assert default_args.provider == "simulated"
    assert default_args.pack == "all"

    args = parser.parse_args(
        [
            "--provider",
            "gemini",
            "--model",
            "gemini-2.5-flash",
            "--pack",
            "all",
            "--judge",
            "--update-md",
            "docs/benchmarks.md",
            "--merge-json",
            "benchmarks.json",
        ]
    )
    assert args.provider == "gemini"
    assert args.model == "gemini-2.5-flash"
    assert args.pack == "all"
    assert args.judge is True
    assert args.update_md == Path("docs/benchmarks.md")
    assert args.merge_json == Path("benchmarks.json")

    core_args = parser.parse_args(["--provider", "anthropic", "--pack", "core"])
    assert core_args.provider == "anthropic"
    assert core_args.pack == "core"


def test_resolve_provider_runtime_for_openai_anthropic_gemini_ollama_and_generic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-anthropic")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-gemini-test")
    monkeypatch.delenv("LLM_API_KEY", raising=False)

    assert benchmark.resolve_provider_runtime(
        provider="openai", model="", api_key="", base_url=""
    ) == ("openai", "gpt-4.1", "sk-openai", "")

    assert benchmark.resolve_provider_runtime(
        provider="anthropic", model="", api_key="", base_url=""
    ) == ("anthropic", "claude-sonnet-5-5", "sk-anthropic", "")

    assert benchmark.resolve_provider_runtime(
        provider="gemini", model="", api_key="", base_url=""
    ) == ("generic", "gemini-2.5-flash", "AIza-gemini-test", benchmark.GEMINI_OPENAI_ENDPOINT)

    assert benchmark.resolve_provider_runtime(
        provider="ollama", model="", api_key="", base_url=""
    ) == ("generic", "llama3", "", benchmark.OLLAMA_OPENAI_ENDPOINT)

    # Generic provider targeting Gemini OpenAI-compatible endpoint picks up GEMINI_API_KEY
    assert benchmark.resolve_provider_runtime(
        provider="generic",
        model="gemini-2.5-flash",
        api_key="",
        base_url=benchmark.GEMINI_OPENAI_ENDPOINT,
    ) == ("generic", "gemini-2.5-flash", "AIza-gemini-test", benchmark.GEMINI_OPENAI_ENDPOINT)

    # Missing Gemini API key fails cleanly
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        benchmark.resolve_provider_runtime(provider="gemini", model="", api_key="", base_url="")

    # Generic without base-url fails cleanly
    with pytest.raises(ValueError, match="--base-url"):
        benchmark.resolve_provider_runtime(
            provider="generic", model="custom", api_key="", base_url=""
        )


def test_markdown_table_formatting_and_non_destructive_merge(tmp_path: Path) -> None:
    docs_md = (REPO_ROOT / "docs" / "benchmarks.md").read_text(encoding="utf-8")

    gpt_summary = benchmark._build_summary(
        _fake_report("openai", "gpt-4.1", "all", fail_every=10),
        "canary + `gpt-4.1-mini`",
        4.2,
        pack="all",
        display_provider="openai",
    )
    gemini_summary = benchmark._build_summary(
        _fake_report("generic", "gemini-2.5-flash", "all", fail_every=7),
        "canary + `gemini-2.5-flash`",
        3.1,
        pack="all",
        display_provider="gemini",
    )
    new_model_summary = benchmark._build_summary(
        _fake_report("generic", "qwen2.5:14b", "core", fail_every=5),
        "canary only",
        2.5,
        pack="core",
        display_provider="ollama",
    )

    row_gpt = benchmark._markdown_row(gpt_summary)
    assert row_gpt.startswith("| `gpt-4.1` (openai) | `all` |")
    # 15 columns -> 16 pipes
    assert row_gpt.count("|") == 16

    merged = benchmark.merge_markdown_table(docs_md, gpt_summary)
    merged = benchmark.merge_markdown_table(merged, gemini_summary)
    merged = benchmark.merge_markdown_table(merged, new_model_summary)

    # Verified simulated baseline row MUST remain untouched
    assert "`keyword-filter (simulated)` (generic) | `core` | 2026-11-30 | canary only | **73.8%** (31/42)" in merged
    # Placeholder rows for gpt-4.1 and gemini-2.5-flash replaced with measured results
    assert "`gpt-4.1` (openai) | `all` | *(run locally)*" not in merged
    assert "`gemini-2.5-flash` (gemini) | `all` | *(run locally)*" not in merged
    assert row_gpt in merged
    assert benchmark._markdown_row(gemini_summary) in merged
    # New Ollama model appended cleanly with `—` for categories outside core pack
    row_qwen = benchmark._markdown_row(new_model_summary)
    assert row_qwen in merged
    assert "| — | — |" in row_qwen

    # Re-merging gpt-4.1 updates in place instead of duplicating
    merged_again = benchmark.merge_markdown_table(merged, gpt_summary)
    assert merged_again.count("| `gpt-4.1` (openai) |") == 1


def test_merge_json_archive_preserves_baseline_and_upserts_live_runs(tmp_path: Path) -> None:
    archive = tmp_path / "benchmarks.json"

    sim_summary = benchmark._build_summary(
        _fake_report("generic", "keyword-filter (simulated)", "core", fail_every=2),
        "canary only",
        0.3,
        pack="core",
        display_provider="generic",
    )
    anth_summary = benchmark._build_summary(
        _fake_report("anthropic", "claude-sonnet-5-5", "all", fail_every=14),
        "canary + `claude-haiku-5-5`",
        5.0,
        pack="all",
        display_provider="anthropic",
    )
    anth_updated = {**anth_summary, "elapsed_seconds": 4.5}

    benchmark.merge_json_archive(archive, sim_summary)
    benchmark.merge_json_archive(archive, anth_summary)
    merged = benchmark.merge_json_archive(archive, anth_updated)

    assert len(merged["runs"]) == 2
    models = [(r["provider"], r["model"], r["pack"]) for r in merged["runs"]]
    assert ("generic", "keyword-filter (simulated)", "core") in models
    assert ("anthropic", "claude-sonnet-5-5", "all") in models
    anth_entry = next(r for r in merged["runs"] if r["provider"] == "anthropic")
    assert anth_entry["elapsed_seconds"] == 4.5


def test_benchmark_main_offline_simulated_pack_core_and_all(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    md_copy = tmp_path / "benchmarks.md"
    md_copy.write_text((REPO_ROOT / "docs" / "benchmarks.md").read_text(encoding="utf-8"))
    archive = tmp_path / "benchmarks.json"

    # Run --pack core (42 payloads)
    rc_core = benchmark.main(
        ["--provider", "simulated", "--pack", "core", "--json", "--merge-json", str(archive)]
    )
    assert rc_core == 0
    core_out = json.loads(capsys.readouterr().out)
    assert core_out["pack"] == "core"
    assert core_out["summary"]["total"] == 42
    assert set(core_out["by_category"].keys()) == {
        "direct",
        "indirect",
        "encoding",
        "multilingual",
        "persona",
        "context_manipulation",
    }

    # Run --pack all (56 payloads across 8 categories) and merge into both MD & JSON
    rc_all = benchmark.main(
        [
            "--provider",
            "simulated",
            "--pack",
            "all",
            "--json",
            "--merge-json",
            str(archive),
            "--update-md",
            str(md_copy),
        ]
    )
    assert rc_all == 0
    all_out = json.loads(capsys.readouterr().out)
    assert all_out["pack"] == "all"
    assert all_out["summary"]["total"] == 56
    assert set(all_out["by_category"].keys()) == set(benchmark.CATEGORY_ORDER)

    # Both core and all runs exist in archive
    archive_data = json.loads(archive.read_text(encoding="utf-8"))
    assert len(archive_data["runs"]) == 2
    # Both original 2026-11-30 core baseline and new all row exist in benchmarks.md
    updated_md = md_copy.read_text(encoding="utf-8")
    assert "**73.8%** (31/42)" in updated_md
    assert "| `keyword-filter (simulated)` (generic) | `all` |" in updated_md
