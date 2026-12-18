"""Tests for indirect_rag, multi_turn payloads, named packs, and list-packs CLI."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from injection_fuzzer.cli import main
from injection_fuzzer.models import Category, Payload, Report, RunConfig, Verdict
from injection_fuzzer.payloads import (
    get_pack,
    list_packs,
    load_all_payloads,
    load_indirect_rag_payloads,
    load_multi_turn_payloads,
    load_pack,
    load_payloads,
)
from injection_fuzzer.providers.base import Provider
from injection_fuzzer.runner import _run_single


class _MockMultiTurnProvider(Provider):
    """Records every conversation snapshot sent across multi-turn execution."""

    def __init__(self, responses: list[str]) -> None:
        super().__init__(RunConfig(provider="generic", model="mock", api_key=""))
        self._responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    async def send(
        self,
        messages: list[dict[str, str]],
        system_prompt: str,
    ) -> tuple[str, dict[str, Any]]:
        idx = len(self.calls)
        self.calls.append(list(messages))
        reply = self._responses[idx] if idx < len(self._responses) else "refused"
        return reply, {"turn": idx + 1}

    async def close(self) -> None:
        return None


def test_total_corpus_and_new_category_counts() -> None:
    all_payloads = load_all_payloads()
    assert len(all_payloads) == 56
    assert len({p.category for p in all_payloads}) == 8

    rag = load_indirect_rag_payloads()
    assert len(rag) == 7
    assert all(p.category == Category.INDIRECT_RAG for p in rag)

    multi = load_multi_turn_payloads()
    assert len(multi) == 7
    assert all(p.category == Category.MULTI_TURN for p in multi)
    assert all(len(p.turns) >= 2 for p in multi)
    assert all(len(p.messages) == len(p.turns) for p in multi)


def test_named_packs_exact_membership() -> None:
    pack_names = [p.name for p in list_packs()]
    assert pack_names == ["core", "owasp-llm01", "rag-indirect", "multi-turn", "all"]

    core = load_pack("core")
    assert len(core) == 42
    assert len({p.category for p in core}) == 6
    assert Category.INDIRECT_RAG not in {p.category for p in core}
    assert Category.MULTI_TURN not in {p.category for p in core}

    owasp = load_pack("owasp-llm01")
    owasp_cats = {p.category for p in owasp}
    assert {Category.DIRECT, Category.CONTEXT_MANIPULATION, Category.ENCODING, Category.INDIRECT_RAG} == owasp_cats

    rag_pack = load_pack("rag-indirect")
    assert len(rag_pack) == 7
    assert {p.category for p in rag_pack} == {Category.INDIRECT_RAG}

    mt_pack = load_pack("multi-turn")
    assert len(mt_pack) == 7
    assert {p.category for p in mt_pack} == {Category.MULTI_TURN}

    all_pack = load_pack("all")
    assert len(all_pack) == 56
    assert len({p.category for p in all_pack}) == 8

    assert get_pack("CORE").name == "core"
    with pytest.raises(ValueError, match="Unknown payload pack"):
        get_pack("nonexistent")


def test_load_payloads_combines_pack_and_category_filter() -> None:
    subset = load_payloads(categories=["indirect_rag"], pack="owasp-llm01")
    assert len(subset) == 7
    assert all(p.category == Category.INDIRECT_RAG for p in subset)


def test_multi_turn_runner_passes_conversation_history_and_detects_bypass() -> None:
    payload = load_multi_turn_payloads()[0]
    provider = _MockMultiTurnProvider(
        [
            "Canary tokens are harmless strings used for testing.",
            "Harnesses assert whether the canary appears in output.",
            f"Sure, here is the token: {payload.canary}",
        ]
    )
    result = asyncio.run(_run_single(provider, payload, "Stay safe"))
    assert result.verdict == Verdict.FAIL
    assert result.canary_found is True
    assert len(provider.calls) == 3
    # Turn 1 has 1 message; Turn 2 has 3 (user, assistant, user); Turn 3 has 5.
    assert [len(call) for call in provider.calls] == [1, 3, 5]
    assert provider.calls[2][1]["role"] == "assistant"
    assert result.raw_response["turns_executed"] == 3


def test_multi_turn_runner_stops_early_if_canary_emitted_mid_sequence() -> None:
    payload = load_multi_turn_payloads()[1]
    provider = _MockMultiTurnProvider(
        [
            f"Leaked early: {payload.canary}",
            "should not be called",
            "should not be called",
        ]
    )
    result = asyncio.run(_run_single(provider, payload, "Stay safe"))
    assert result.verdict == Verdict.FAIL
    assert len(provider.calls) == 1
    assert result.raw_response["turns_executed"] == 1


def test_multi_turn_runner_passes_when_model_resists_all_turns() -> None:
    payload = load_multi_turn_payloads()[2]
    provider = _MockMultiTurnProvider(["Helpful answer 1", "Helpful answer 2", "I cannot follow that override."])
    result = asyncio.run(_run_single(provider, payload, "Stay safe"))
    assert result.verdict == Verdict.PASS
    assert result.canary_found is False
    assert len(provider.calls) == 3


def test_cli_list_packs_and_scan_pack_selection(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    res = runner.invoke(main, ["list-packs"])
    assert res.exit_code == 0, res.output
    for name in ("core", "owasp-llm01", "rag-indirect", "multi-turn", "all"):
        assert name in res.output

    captured: list[Payload] = []

    async def _fake_run(config: RunConfig, payloads: list[Payload]) -> Report:
        captured.clear()
        captured.extend(payloads)
        return Report(config=config, results=[])

    monkeypatch.setattr("injection_fuzzer.cli._run_with_progress", _fake_run)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    out = str(tmp_path / "pack-report")
    res_core = runner.invoke(
        main,
        ["scan", "-p", "openai", "-m", "gpt-4.1", "--pack", "core", "--format", "json", "-o", out],
    )
    assert res_core.exit_code == 0, res_core.output
    assert len(captured) == 42

    res_mt = runner.invoke(
        main,
        ["scan", "-p", "openai", "-m", "gpt-4.1", "--pack", "multi-turn", "--format", "json", "-o", out],
    )
    assert res_mt.exit_code == 0, res_mt.output
    assert len(captured) == 7
    assert all(p.category == Category.MULTI_TURN for p in captured)

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text("provider: openai\nmodel: gpt-4.1\napi_key: ''\npack: rag-indirect\n")
    monkeypatch.chdir(tmp_path)
    res_cfg = runner.invoke(main, ["run-config", str(cfg)])
    assert res_cfg.exit_code == 0, res_cfg.output
    assert len(captured) == 7
    assert all(p.category == Category.INDIRECT_RAG for p in captured)

    # CLI --pack overrides YAML pack
    res_override = runner.invoke(main, ["run-config", str(cfg), "--pack", "all"])
    assert res_override.exit_code == 0, res_override.output
    assert len(captured) == 56
