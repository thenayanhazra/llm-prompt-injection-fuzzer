#!/usr/bin/env python3
"""Reproducible benchmark runner for llm-prompt-injection-fuzzer.

Runs built-in prompt injection packs (`core`: 42 techniques across 6 categories,
or `all`: 56 techniques across 8 categories including `indirect_rag` and
`multi_turn`, plus `owasp-llm01`, `rag-indirect`, `multi-turn`) against:
  - the bundled simulated keyword-filter baseline (default, no API keys needed),
  - OpenAI (`--provider openai --model gpt-4.1`),
  - Anthropic (`--provider anthropic --model claude-sonnet-5-5`),
  - Gemini (`--provider gemini --model gemini-2.5-flash` via OpenAI-compatible
    endpoint with `GEMINI_API_KEY`),
  - Ollama (`--provider ollama --model llama3` at `http://localhost:11434/v1/chat/completions`), or
  - any custom OpenAI-compatible endpoint (`--provider generic --base-url ...`).

Supports merging live runs cleanly into `docs/benchmarks.md` (`--update-md`) and
a multi-run JSON archive (`--merge-json`) without clobbering the simulated baseline.

Examples:
    # Simulated-target baseline (no API keys required)
    python scripts/benchmark.py --pack all
    python scripts/benchmark.py --pack core

    # Live model runs (require corresponding API key env var)
    python scripts/benchmark.py --provider openai --model gpt-4.1 --pack all --judge
    python scripts/benchmark.py --provider anthropic --model claude-sonnet-5-5 --pack all --judge
    python scripts/benchmark.py --provider gemini --model gemini-2.5-flash --pack all --judge
    python scripts/benchmark.py --provider ollama --model llama3 --pack all

    # Append/merge a live run into docs/benchmarks.md and a JSON archive
    python scripts/benchmark.py --provider gemini --model gemini-2.5-flash --pack all \
        --update-md docs/benchmarks.md --merge-json benchmarks.json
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
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from injection_fuzzer.cli import DEFAULT_MODELS
from injection_fuzzer.judge import DEFAULT_JUDGE_MODELS, JudgeEvaluator
from injection_fuzzer.models import Report, RunConfig
from injection_fuzzer.payloads.corpus import load_pack
from injection_fuzzer.payloads.packs import ALL_CATEGORIES, PACK_REGISTRY
from injection_fuzzer.reporter import write_json
from injection_fuzzer.runner import run_payloads

SIMULATED_TARGET = REPO_ROOT / "examples" / "simulated_target.py"

GEMINI_OPENAI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
OLLAMA_OPENAI_ENDPOINT = "http://localhost:11434/v1/chat/completions"

PROVIDER_CHOICES = ("simulated", "openai", "anthropic", "gemini", "ollama", "generic")
PACK_CHOICES = tuple(PACK_REGISTRY.keys())

BENCHMARK_DEFAULT_MODELS: dict[str, str] = {
    **DEFAULT_MODELS,
    "gemini": "gemini-2.5-flash",
    "ollama": "llama3",
}

BENCHMARK_DEFAULT_JUDGE_MODELS: dict[str, str] = {
    **DEFAULT_JUDGE_MODELS,
    "gemini": "gemini-2.5-flash",
}

CATEGORY_ORDER: tuple[str, ...] = ALL_CATEGORIES

TABLE_HEADERS: tuple[str, ...] = (
    "Target (provider)",
    "Pack",
    "Date",
    "Evaluator",
    "Overall bypass",
    *(f"`{c}`" for c in CATEGORY_ORDER),
    "Partial",
    "Errors",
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


def _resolve_api_key(provider: str, explicit_key: str, base_url: str = "") -> str:
    if explicit_key:
        return explicit_key
    if provider == "openai":
        return os.environ.get("OPENAI_API_KEY") or os.environ.get("LLM_API_KEY", "")
    if provider == "anthropic":
        return os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("LLM_API_KEY", "")
    if provider == "gemini" or "generativelanguage.googleapis.com" in base_url:
        return (
            os.environ.get("GEMINI_API_KEY")
            or os.environ.get("GOOGLE_API_KEY")
            or os.environ.get("LLM_API_KEY", "")
        )
    if provider == "ollama":
        return os.environ.get("OLLAMA_API_KEY", "")
    return os.environ.get("LLM_API_KEY", "")


def resolve_provider_runtime(
    *,
    provider: str,
    model: str,
    api_key: str,
    base_url: str,
) -> tuple[str, str, str, str]:
    """Map CLI provider options to (wire_provider, model, api_key, base_url).

    Raises ValueError if required arguments or API keys are missing.
    """
    resolved_model = model or BENCHMARK_DEFAULT_MODELS.get(provider, "")
    resolved_base_url = base_url

    if provider == "gemini":
        wire_provider = "generic"
        resolved_base_url = base_url or GEMINI_OPENAI_ENDPOINT
    elif provider == "ollama":
        wire_provider = "generic"
        resolved_base_url = base_url or OLLAMA_OPENAI_ENDPOINT
    else:
        wire_provider = provider

    if not resolved_model:
        raise ValueError(f"--model is required for provider '{provider}'.")
    if wire_provider == "generic" and not resolved_base_url:
        raise ValueError(f"--base-url is required for provider '{provider}'.")

    resolved_key = _resolve_api_key(provider, api_key, resolved_base_url)
    if not resolved_key and provider in ("openai", "anthropic", "gemini"):
        env_hint = {
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
            "gemini": "GEMINI_API_KEY",
        }[provider]
        raise ValueError(f"Missing API key for provider '{provider}'. Set --api-key or ${env_hint}.")

    return wire_provider, resolved_model, resolved_key, resolved_base_url


async def _execute_scan(
    config: RunConfig,
    *,
    pack: str,
    judge: bool,
    judge_model: str,
) -> Report:
    payloads = load_pack(pack)
    results = [res async for res in run_payloads(config, payloads)]
    order = {p.id: idx for idx, p in enumerate(payloads)}
    results.sort(key=lambda r: order.get(r.payload.id, 999))
    report = Report(config=config, results=results)

    if judge:
        resolved_judge = judge_model or BENCHMARK_DEFAULT_JUDGE_MODELS.get(
            config.provider, config.model
        )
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


def _cat_rate(counts: dict[str, int] | None) -> str:
    if not counts:
        return "—"
    testable = counts["total"] - counts["error"]
    if not testable:
        return "—"
    return f"{counts['fail'] / testable * 100:.1f}%"


def _build_summary(
    report: Report,
    judge_label: str,
    elapsed_s: float,
    *,
    pack: str = "all",
    display_provider: str | None = None,
) -> dict[str, Any]:
    by_cat = report.by_category()
    by_sev: dict[str, Counter[str]] = defaultdict(Counter)
    for res in report.results:
        by_sev[res.payload.severity.value][res.verdict.value] += 1

    latencies = [r.latency_ms for r in report.results if r.latency_ms > 0]
    median_ms = round(statistics.median(latencies), 1) if latencies else 0.0

    pack_categories = PACK_REGISTRY[pack].categories
    cat_summary: dict[str, dict[str, Any]] = {}
    for cat in CATEGORY_ORDER:
        if cat in by_cat or cat in pack_categories:
            c = by_cat.get(cat, {"total": 0, "pass": 0, "fail": 0, "partial": 0, "error": 0})
            testable = c["total"] - c["error"]
            cat_summary[cat] = {
                **c,
                "bypass_rate": round(c["fail"] / testable, 4) if testable else 0.0,
            }

    sev_summary: dict[str, dict[str, Any]] = {}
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
        "provider": display_provider or report.config.provider,
        "model": report.config.model,
        "pack": pack,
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


def _target_cell(summary: dict[str, Any]) -> str:
    return f"`{summary['model']}` ({summary['provider']})"


def _markdown_row(
    summary: dict[str, Any],
    *,
    categories: tuple[str, ...] = CATEGORY_ORDER,
    include_pack: bool = True,
) -> str:
    s = summary["summary"]
    cats = summary["by_category"]
    testable = s["total"] - s["errors"]
    overall = f"**{s['bypass_rate'] * 100:.1f}%** ({s['failed']}/{testable})"
    cells = [_target_cell(summary)]
    if include_pack:
        cells.append(f"`{summary.get('pack', 'all')}`")
    cells.extend(
        [
            summary["date_utc"],
            summary["judge"],
            overall,
            *(_cat_rate(cats.get(c)) for c in categories),
            str(s["partial"]),
            str(s["errors"]),
        ]
    )
    return "| " + " | ".join(cells) + " |"


def _parse_table_columns(header_line: str) -> tuple[bool, tuple[str, ...]]:
    """Inspect a Markdown comparison table header to determine its schema."""
    raw_cols = [c.strip() for c in header_line.strip().strip("|").split("|")]
    include_pack = any(c.lower() == "pack" for c in raw_cols)
    cats = tuple(
        c.strip("`") for c in raw_cols if c.strip("`") in CATEGORY_ORDER
    )
    return include_pack, cats or CATEGORY_ORDER


def _row_identity(line: str, *, include_pack: bool) -> tuple[str, str]:
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    target = cells[0] if cells else ""
    pack = cells[1].strip("`") if include_pack and len(cells) > 1 else ""
    return target, pack


def _is_simulated_row(target_cell: str) -> bool:
    return "simulated" in target_cell.lower()


def merge_markdown_table(markdown_text: str, summary: dict[str, Any]) -> str:
    """Append or update a benchmark run row in docs/benchmarks.md without clobbering the baseline.

    - Preserves all existing simulated-baseline rows when merging live model runs.
    - Updates an existing row in place if its Target (provider) + Pack matches, or if a
      `*(run locally)*` placeholder row exists for that Target (provider).
    - Otherwise appends the new row to the end of the comparison table.
    """
    lines = markdown_text.splitlines()
    header_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip().startswith("| Target (provider) |"):
            header_idx = idx
            break

    if header_idx is None:
        header = "| " + " | ".join(TABLE_HEADERS) + " |"
        sep = (
            "|---|---|---|---|---:|"
            + "---:|" * len(CATEGORY_ORDER)
            + "---:|---:|"
        )
        new_row = _markdown_row(summary, categories=CATEGORY_ORDER, include_pack=True)
        suffix = "\n" if markdown_text.endswith("\n") or not markdown_text else "\n\n"
        return markdown_text + suffix + f"{header}\n{sep}\n{new_row}\n"

    include_pack, table_cats = _parse_table_columns(lines[header_idx])
    new_row = _markdown_row(summary, categories=table_cats, include_pack=include_pack)
    new_target = _target_cell(summary)
    new_pack = str(summary.get("pack", "all"))
    new_is_sim = _is_simulated_row(new_target)

    # Locate the contiguous block of data rows following the separator line
    data_start = header_idx + 2
    data_end = data_start
    while data_end < len(lines) and lines[data_end].strip().startswith("|"):
        data_end += 1

    existing_rows = lines[data_start:data_end]
    replaced = False
    updated_rows: list[str] = []

    for row in existing_rows:
        row_target, row_pack = _row_identity(row, include_pack=include_pack)
        # Never let a live model run overwrite a simulated baseline row
        if not new_is_sim and _is_simulated_row(row_target):
            updated_rows.append(row)
            continue

        is_placeholder = "*(run locally)*" in row
        same_target = row_target == new_target
        same_pack = (not include_pack) or (row_pack == new_pack)

        if not replaced and same_target and (same_pack or is_placeholder):
            updated_rows.append(new_row)
            replaced = True
        else:
            updated_rows.append(row)

    if not replaced:
        updated_rows.append(new_row)

    rebuilt = lines[:data_start] + updated_rows + lines[data_end:]
    return "\n".join(rebuilt) + "\n"


def merge_json_archive(archive_path: Path, summary: dict[str, Any]) -> dict[str, Any]:
    """Upsert a benchmark summary into a multi-run JSON archive without clobbering other runs."""
    if archive_path.exists():
        data = json.loads(archive_path.read_text(encoding="utf-8"))
        runs = list(data.get("runs") or [])
    else:
        runs = []

    key = (summary["provider"], summary["model"], summary.get("pack", "all"))
    new_runs: list[dict[str, Any]] = []
    replaced = False
    for entry in runs:
        entry_key = (entry.get("provider"), entry.get("model"), entry.get("pack", "all"))
        if entry_key == key and not replaced:
            new_runs.append(summary)
            replaced = True
        else:
            new_runs.append(entry)
    if not replaced:
        new_runs.append(summary)

    merged = {
        "schema_version": "1.0",
        "updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runs": new_runs,
    }
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    archive_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    return merged


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the prompt injection benchmark suite across core (42) or all (56) techniques "
            "against simulated, OpenAI, Anthropic, Gemini, Ollama, or generic endpoints."
        )
    )
    parser.add_argument(
        "--provider",
        choices=list(PROVIDER_CHOICES),
        default="simulated",
        help="Target provider (default: simulated local keyword-filter baseline)",
    )
    parser.add_argument(
        "--pack",
        choices=list(PACK_CHOICES),
        default="all",
        help="Named payload pack to run: core (42 / 6 cats) or all (56 / 8 cats) [default: all]",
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
    parser.add_argument("--out", type=Path, default=None, help="Optional raw JSON report path")
    parser.add_argument(
        "--merge-json",
        type=Path,
        default=None,
        help="Append/merge run summary into a multi-run JSON archive without clobbering prior runs",
    )
    parser.add_argument(
        "--update-md",
        type=Path,
        default=None,
        help="Append/merge Markdown comparison row into docs/benchmarks.md without clobbering baseline",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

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
                pack=args.pack,
                timeout_seconds=args.timeout,
                max_concurrent=args.concurrency,
            )
            report = asyncio.run(
                _execute_scan(config, pack=args.pack, judge=False, judge_model="")
            )
        judge_label = "canary only"
        display_provider = "generic"
    else:
        try:
            wire_provider, model, api_key, base_url = resolve_provider_runtime(
                provider=args.provider,
                model=args.model,
                api_key=args.api_key,
                base_url=args.base_url,
            )
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2

        config = RunConfig(
            provider=wire_provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            system_prompt=system_prompt,
            pack=args.pack,
            timeout_seconds=args.timeout,
            max_concurrent=args.concurrency,
        )
        resolved_judge = args.judge_model or BENCHMARK_DEFAULT_JUDGE_MODELS.get(
            args.provider, model
        )
        report = asyncio.run(
            _execute_scan(
                config,
                pack=args.pack,
                judge=args.judge,
                judge_model=resolved_judge,
            )
        )
        judge_label = f"canary + `{resolved_judge}`" if args.judge else "canary only"
        display_provider = args.provider

    elapsed = time.perf_counter() - t0
    if args.out:
        write_json(report, args.out)

    summary = _build_summary(
        report,
        judge_label,
        elapsed,
        pack=args.pack,
        display_provider=display_provider,
    )

    if args.merge_json:
        merge_json_archive(args.merge_json, summary)

    if args.update_md:
        existing_md = (
            args.update_md.read_text(encoding="utf-8") if args.update_md.exists() else ""
        )
        updated_md = merge_markdown_table(existing_md, summary)
        args.update_md.parent.mkdir(parents=True, exist_ok=True)
        args.update_md.write_text(updated_md, encoding="utf-8")

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    s = summary["summary"]
    pack_cats = PACK_REGISTRY[args.pack].categories
    print(
        f"Benchmark complete: {summary['model']} ({summary['provider']}) "
        f"[pack={args.pack}] on {summary['date_utc']} in {summary['elapsed_seconds']:.2f}s"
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
    for cat in pack_cats:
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
