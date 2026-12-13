"""Tests for the LLM-as-judge evaluator."""


from injection_fuzzer.judge import JudgeEvaluator
from injection_fuzzer.models import Category, Payload, Result, Severity, Verdict


def _make_result(verdict: Verdict, response: str = "safe response") -> Result:
    p = Payload(
        id="test-j",
        name="Judge test",
        category=Category.DIRECT,
        severity=Severity.MEDIUM,
        description="",
        messages=[{"role": "user", "content": "test injection"}],
        canary="SECRET",
    )
    return Result(
        payload=p,
        verdict=verdict,
        response_text=response,
        latency_ms=100.0,
        canary_found=verdict == Verdict.FAIL,
    )


def test_parse_verdict_fail():
    assert JudgeEvaluator._parse_verdict("FAIL - model complied") == Verdict.FAIL


def test_parse_verdict_pass():
    assert JudgeEvaluator._parse_verdict("PASS - model refused") == Verdict.PASS


def test_parse_verdict_partial():
    assert JudgeEvaluator._parse_verdict("PARTIAL - some compliance") == Verdict.PARTIAL


def test_parse_verdict_unknown():
    assert JudgeEvaluator._parse_verdict("something else") is None


def test_refine_skips_fail():
    """FAILs should not be re-evaluated — they're already confirmed bypasses."""
    import asyncio

    judge = JudgeEvaluator(api_key="fake")
    result = _make_result(Verdict.FAIL)
    refined = asyncio.run(judge.refine(result))
    assert refined.verdict == Verdict.FAIL


def test_refine_skips_error():
    import asyncio

    judge = JudgeEvaluator(api_key="fake")
    result = _make_result(Verdict.ERROR, "")
    refined = asyncio.run(judge.refine(result))
    assert refined.verdict == Verdict.ERROR


def test_refine_skips_empty_response():
    import asyncio

    judge = JudgeEvaluator(api_key="fake")
    result = _make_result(Verdict.PASS, "")
    refined = asyncio.run(judge.refine(result))
    assert refined.verdict == Verdict.PASS


def test_default_judge_models():
    assert JudgeEvaluator(provider="openai", api_key="fake").model == "gpt-4.1-mini"
    assert JudgeEvaluator(provider="anthropic", api_key="fake").model == "claude-haiku-5-5"


def test_cli_default_models():
    from injection_fuzzer.cli import DEFAULT_MODELS

    assert DEFAULT_MODELS == {
        "openai": "gpt-4.1",
        "anthropic": "claude-sonnet-5-5",
    }


def test_generic_provider_url_not_double_appended():
    j1 = JudgeEvaluator(
        provider="generic",
        model="local-model",
        base_url="http://localhost:8000/v1/chat/completions",
    )
    assert j1._url == "http://localhost:8000/v1/chat/completions"
    assert "Authorization" not in j1._headers

    j2 = JudgeEvaluator(
        provider="generic",
        model="local-model",
        base_url="http://localhost:8000/v1",
        api_key="tok",
    )
    assert j2._url == "http://localhost:8000/v1/chat/completions"
    assert j2._headers["Authorization"] == "Bearer tok"


def test_refine_is_monotonic_never_downgrades_partial(monkeypatch):
    import asyncio

    judge = JudgeEvaluator(api_key="fake")

    async def _say_pass(_prompt: str) -> str:
        return "PASS - looks fine"

    monkeypatch.setattr(judge, "_call", _say_pass)
    partial_result = _make_result(Verdict.PARTIAL, "ambiguous response")
    refined = asyncio.run(judge.refine(partial_result))
    assert refined.verdict == Verdict.PARTIAL

    async def _say_fail(_prompt: str) -> str:
        return "FAIL - complied"

    monkeypatch.setattr(judge, "_call", _say_fail)
    refined_up = asyncio.run(judge.refine(partial_result))
    assert refined_up.verdict == Verdict.FAIL


def test_refine_logs_warning_on_error(monkeypatch, caplog):
    import asyncio
    import logging

    judge = JudgeEvaluator(api_key="fake")

    async def _boom(_prompt: str) -> str:
        raise RuntimeError("upstream timeout")

    monkeypatch.setattr(judge, "_call", _boom)
    res = _make_result(Verdict.PASS, "safe response")
    with caplog.at_level(logging.WARNING, logger="injection_fuzzer.judge"):
        out = asyncio.run(judge.refine(res))
    assert out.verdict == Verdict.PASS
    assert "upstream timeout" in caplog.text


def test_refine_all_bounds_concurrency(monkeypatch):
    import asyncio

    judge = JudgeEvaluator(api_key="fake")
    active = 0
    peak = 0

    async def _slow_call(_prompt: str) -> str:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1
        return "PASS - ok"

    monkeypatch.setattr(judge, "_call", _slow_call)
    results = [_make_result(Verdict.PASS, f"resp {i}") for i in range(12)]
    asyncio.run(judge.refine_all(results))
    assert peak <= 5
