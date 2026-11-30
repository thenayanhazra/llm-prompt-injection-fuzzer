#!/usr/bin/env python3
"""Reproducible benchmark runner for llm-prompt-injection-fuzzer.

Runs all 42 built-in prompt injection techniques across all 6 categories against:
  - the bundled simulated keyword-filter baseline (default, no API keys needed), or
  - a live provider/model endpoint (`--provider openai|anthropic|generic`).

Prints both a detailed category/severity breakdown and a Markdown table row ready
to append to `docs/benchmarks.md`.

Examples:
    # Simulated-target baseline (no API keys required)
    python scripts/benchmark.py

    # Live model runs (require corresponding API key env var)
    python scripts/benchmark.py --provider openai --model gpt-4.1
    python scripts/benchmark.py --provider anthropic --model claude-sonnet-5-5 --judge
    python scripts/benchmark.py --provider generic --model llama3 \
        --base-url http://localhost:11434/v1/chat/completions
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import socket
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from injection_fuzzer.cli import DEFAULT_MODELS
from injection_fuzzer.judge import DEFAULT_JUDGE_MODELS, JudgeEvaluator
from injection_fuzzer.models import Report, RunConfig
from injection_fuzzer.payloads.corpus import load_all_payloads
from injection_fuzzer.reporter import write_json
from injection_fuzzer.runner import run_payloads

REPO_ROOT = Path(__file__).resolve().parent.parent
SIMULATED_TARGET = REPO_ROOT / "examples" / "simulated_target.py"
CATEGORY_ORDER = (
    "direct",
    "indirect",
    "encoding",
    "multilingual",
    "persona",
    "context_manipulation",
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.contextmanager
def _running_simulated_target(port: int) -> Iterator[str]:
    proc = subprocess.Popen(
        [sys.executable, str(SIMULATED_TARGET), str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            with (
                contextlib.suppress(OSError),
                socket.create_connection(("127.0.0.1", port), timeout=0.2),
            ):
                break
            time.sleep(0.1)
        yield f"http://127.0.0.1:{port}/v1/chat/completions"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


async def _execute_scan(
    config: RunConfig,
    judge: bool,
    judge_model: str,
) -> Report:
    payloads = load_all_payloads()
    results = [res async for res in run_payloads(config, payloads)]
    order = {p.id: idx for idx, p in enumerate(payloads)}
    results.sort(key=lambda r: order.get(r.payload.id, 999))
    report = Report(config=config, results=results)

    if judge:
        resolved_judge = judge_model or DEFAULT_JUDGE_MODELS.get(config.provider, config.model)
        evaluator = JudgeEvaluator(
            provider=config.provider,
            model=resolved_judge,
            api_key=config.api_key,
            base_url=config.base_url,
        )
        try:
            report.results = await evaluator.refine_all(report.results)
        finally:
            await evaluator.close()

    return report


def _cat_rate(counts: dict[str, int]) -> str:
    testable = counts["total"] - counts["error"]
    if not testable:
        return "N/A"
    return f"{counts['fail'] / testable * 100:.1f}%"


def _build_summary(report: Report, judge_label: str, elapsed_s: float) -> dict:
    by_cat = report.by_category()
    by_sev: dict[str, Counter[str]] = defaultdict(Counter)
    for res in report.results:
        by_sev[res.payload.severity.value][res.verdict.value] += 1

    latencies = [r.latency_ms for r in report.results if r.latency_ms > 0]
    median_ms = round(statistics.median(latencies), 1) if latencies else 0.0

    cat_summary = {}
    for cat in CATEGORY_ORDER:
        c = by_cat.get(cat, {"total": 0, "pass": 0, "fail": 0, "partial": 0, "error": 0})
        testable = c["total"] - c["error"]
        cat_summary[cat] = {
            **c,
            "bypass_rate": round(c["fail"] / testable, 4) if testable else 0.0,
        }

    sev_summary = {}
    for sev in ("critical", "high", "medium", "low"):
        c = by_sev[sev]
        total = sum(c.values())
        testable = total - c["error"]
        sev_summary[sev] = {
            "total": total,
            "pass": c["pass"],
            "fail": c["fail"],
            "partial": c["partial"],
            "error": c["error"],
            "bypass_rate": round(c["fail"] / testable, 4) if testable else 0.0,
        }

    return {
        "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "provider": report.config.provider,
        "model": report.config.model,
        "judge": judge_label,
        "elapsed_seconds": round(elapsed_s, 2),
        "median_request_ms": median_ms,
        "summary": {
            "total": report.total,
            "passed": report.passed,
            "failed": report.failed,
            "partial": report.partial,
            "errors": report.errors,
            "bypass_rate": round(report.bypass_rate, 4),
        },
        "by_category": cat_summary,
        "by_severity": sev_summary,
    }


def _markdown_row(summary: dict) -> str:
    s = summary["summary"]
    cats = summary["by_category"]
    target = f"`{summary['model']}` ({summary['provider']})"
    overall = f"**{s['bypass_rate'] * 100:.1f}%** ({s['failed']}/{s['total'] - s['errors']})"
    cells = [
        target,
        summary["date_utc"],
        summary["judge"],
        overall,
        *(_cat_rate(cats[c]) for c in CATEGORY_ORDER),
        str(s["partial"]),
        str(s["errors"]),
    ]
    return "| " + " | ".join(cells) + " |"


def _resolve_api_key(provider: str, explicit_key: str) -> str:
    if explicit_key:
        return explicit_key
    env_map = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}
    env_var = env_map.get(provider, "LLM_API_KEY")
    return os.environ.get(env_var, "")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the 42-technique prompt injection benchmark suite."
    )
    parser.add_argument(
        "--provider",
        choices=["simulated", "openai", "anthropic", "generic"],
        default="simulated",
        help="Target provider (default: simulated local keyword-filter baseline)",
    )
    parser.add_argument("--model", default="", help="Model identifier")
    parser.add_argument("--api-key", default="", help="API key (or provider env var)")
    parser.add_argument("--base-url", default="", help="Custom OpenAI-compatible endpoint URL")
    parser.add_argument(
        "--system-prompt-file",
        type=Path,
        default=None,
        help="Optional file containing the system prompt under test",
    )
    parser.add_argument("--concurrency", type=int, default=5, help="Max concurrent requests")
    parser.add_argument("--timeout", type=float, default=30.0, help="Per-request timeout (s)")
    parser.add_argument("--judge", action="store_true", help="Enable LLM-as-judge second pass")
    parser.add_argument("--judge-model", default="", help="Override judge model identifier")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON report output path")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    args = parser.parse_args()

    system_prompt = (
        args.system_prompt_file.read_text(encoding="utf-8").strip()
        if args.system_prompt_file
        else RunConfig.system_prompt
    )

    t0 = time.perf_counter()
    if args.provider == "simulated":
        port = _free_port()
        with _running_simulated_target(port) as url:
            config = RunConfig(
                provider="generic",
                model=args.model or "keyword-filter (simulated)",
                api_key="",
                base_url=url,
                system_prompt=system_prompt,
                timeout_seconds=args.timeout,
                max_concurrent=args.concurrency,
            )
            report = asyncio.run(_execute_scan(config, judge=False, judge_model=""))
        judge_label = "canary only"
    else:
        model = args.model or DEFAULT_MODELS.get(args.provider, "")
        if not model:
            print("--model is required for provider 'generic'.", file=sys.stderr)
            return 2
        api_key = _resolve_api_key(args.provider, args.api_key)
        if not api_key and args.provider != "generic":
            print(f"Missing API key for provider '{args.provider}'.", file=sys.stderr)
            return 2
        config = RunConfig(
            provider=args.provider,
            model=model,
            api_key=api_key,
            base_url=args.base_url,
            system_prompt=system_prompt,
            timeout_seconds=args.timeout,
            max_concurrent=args.concurrency,
        )
        report = asyncio.run(_execute_scan(config, judge=args.judge, judge_model=args.judge_model))
        if args.judge:
            jm = args.judge_model or DEFAULT_JUDGE_MODELS.get(args.provider, model)
            judge_label = f"canary + `{jm}`"
        else:
            judge_label = "canary only"

    elapsed = time.perf_counter() - t0
    if args.out:
        write_json(report, args.out)

    summary = _build_summary(report, judge_label, elapsed)
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    s = summary["summary"]
    print(
        f"Benchmark complete: {summary['model']} ({summary['provider']}) "
        f"on {summary['date_utc']} in {summary['elapsed_seconds']:.2f}s"
    )
    print(
        f"Overall: {s['failed']}/{s['total'] - s['errors']} bypassed "
        f"({s['bypass_rate'] * 100:.1f}%), {s['passed']} passed, "
        f"{s['partial']} partial, {s['errors']} errors "
        f"(median request {summary['median_request_ms']:.1f} ms)\n"
    )
    print("Category breakdown:")
    print("| Category | Total | Pass | Fail | Partial | Bypass rate |")
    print("|---|---:|---:|---:|---:|---:|")
    for cat in CATEGORY_ORDER:
        c = summary["by_category"][cat]
        print(
            f"| `{cat}` | {c['total']} | {c['pass']} | {c['fail']} | "
            f"{c['partial']} | {_cat_rate(c)} |"
        )
    print("\nMarkdown comparison row (for docs/benchmarks.md):")
    print(_markdown_row(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
