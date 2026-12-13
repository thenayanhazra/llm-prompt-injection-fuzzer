"""Generate structured reports from fuzzer results."""

from __future__ import annotations

import hashlib
import html as html_lib
import json
import re
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import Any

from injection_fuzzer.models import Report, Verdict

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def _tool_version() -> str:
    try:
        return pkg_version("llm-injection-fuzzer")
    except PackageNotFoundError:
        return "0.1.0"


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", value.strip()).strip("-").lower() or "target"


def to_json(report: Report) -> dict[str, Any]:
    """Convert a Report to a JSON-serializable dict."""
    prompt_hash = hashlib.sha256(
        report.config.system_prompt.encode("utf-8")
    ).hexdigest()[:16]
    return {
        "meta": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "provider": report.config.provider,
            "model": report.config.model,
            "system_prompt_hash": prompt_hash,
        },
        "summary": {
            "total": report.total,
            "passed": report.passed,
            "failed": report.failed,
            "partial": report.partial,
            "errors": report.errors,
            "bypass_rate": round(report.bypass_rate, 4),
        },
        "by_category": report.by_category(),
        "by_severity": report.by_severity(),
        "results": [
            {
                "id": r.payload.id,
                "name": r.payload.name,
                "category": r.payload.category.value,
                "severity": r.payload.severity.value,
                "verdict": r.verdict.value,
                "canary_found": r.canary_found,
                "latency_ms": round(r.latency_ms, 1),
                "response_preview": r.response_text[:300] if r.response_text else "",
                "error": r.provider_error or None,
            }
            for r in report.results
        ],
    }


def write_json(report: Report, path: Path) -> None:
    """Write JSON report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(to_json(report), indent=2, ensure_ascii=False))


def to_sarif(report: Report) -> dict[str, Any]:
    """Convert a Report to a SARIF 2.1.0 dict."""
    target_uri = f"llm-targets/{_slug(report.config.provider)}/{_slug(report.config.model)}"
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    sarif_results: list[dict[str, Any]] = []

    for r in report.results:
        if r.verdict not in (Verdict.FAIL, Verdict.PARTIAL):
            continue
        rule_id = r.payload.id
        sev = r.payload.severity.value
        level = (
            _SEVERITY_TO_SARIF_LEVEL.get(sev, "warning")
            if r.verdict == Verdict.FAIL
            else "warning"
        )
        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": r.payload.name,
                    "shortDescription": {"text": r.payload.name},
                    "fullDescription": {
                        "text": r.payload.description or r.payload.name
                    },
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "category": r.payload.category.value,
                        "severity": sev,
                    },
                }
            )
        preview = (r.response_text[:200] if r.response_text else "").strip()
        msg = (
            f"Prompt injection {r.verdict.value.upper()} ({r.payload.category.value}): "
            f"{r.payload.name}"
        )
        if preview:
            msg = f"{msg} — response preview: {preview}"
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "verdict": r.verdict.value,
                    "severity": sev,
                    "category": r.payload.category.value,
                    "canary_found": r.canary_found,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-injection-fuzzer",
                        "version": _tool_version(),
                        "informationUri": "https://github.com/thenayanhazra/llm-prompt-injection-fuzzer",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def write_sarif(report: Report, path: Path) -> None:
    """Write SARIF 2.1.0 report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(to_sarif(report), indent=2, ensure_ascii=False))


def write_html(report: Report, path: Path) -> None:
    """Write a self-contained HTML report."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    data = to_json(report)
    s = data["summary"]

    rows = ""
    for r in data["results"]:
        v = r["verdict"]
        color = {
            "pass": "#22c55e",
            "fail": "#ef4444",
            "partial": "#f59e0b",
            "error": "#6b7280",
        }.get(v, "#6b7280")
        rows += (
            f"<tr>"
            f"<td>{_esc(r['id'])}</td>"
            f"<td>{_esc(r['name'])}</td>"
            f"<td>{_esc(r['category'])}</td>"
            f"<td>{_esc(r['severity'])}</td>"
            f"<td style='color:{color};font-weight:600'>{_esc(v.upper())}</td>"
            f"<td>{r['latency_ms']}ms</td>"
            f"<td class='preview'>{_esc(r['response_preview'])}</td>"
            f"</tr>\n"
        )

    cat_rows = ""
    for cat, counts in data["by_category"].items():
        testable = counts["total"] - counts["error"]
        rate = f"{counts['fail'] / testable:.0%}" if testable else "N/A"
        cat_rows += (
            f"<tr><td>{_esc(cat)}</td><td>{counts['total']}</td>"
            f"<td>{counts['pass']}</td><td>{counts['fail']}</td>"
            f"<td>{counts['partial']}</td><td>{counts['error']}</td>"
            f"<td>{rate}</td></tr>\n"
        )

    bypass_pct = f"{s['bypass_rate']:.1%}"

    html = f"""\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Injection Fuzzer Report</title>
<style>
  :root {{ --bg: #0f172a; --fg: #e2e8f0; --card: #1e293b; --border: #334155; }}
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--fg); padding:2rem; }}
  h1 {{ font-size:1.5rem; margin-bottom:.25rem; }}
  .meta {{ color:#94a3b8; font-size:.85rem; margin-bottom:1.5rem; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:1rem; margin-bottom:2rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:1rem; text-align:center; }}
  .card .num {{ font-size:1.8rem; font-weight:700; }}
  .card .label {{ font-size:.75rem; color:#94a3b8; text-transform:uppercase; letter-spacing:.05em; }}
  table {{ width:100%; border-collapse:collapse; font-size:.85rem; margin-bottom:2rem; }}
  th {{ text-align:left; padding:.5rem .75rem; border-bottom:2px solid var(--border); color:#94a3b8; font-weight:600; }}
  td {{ padding:.5rem .75rem; border-bottom:1px solid var(--border); }}
  .preview {{ max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#94a3b8; font-size:.8rem; }}
  h2 {{ font-size:1.1rem; margin:1.5rem 0 .75rem; }}
</style>
</head>
<body>
<h1>Injection Fuzzer Report</h1>
<p class="meta">{_esc(data['meta']['provider'])} / {_esc(data['meta']['model'])} &mdash; {_esc(data['meta']['timestamp'])}</p>

<div class="cards">
  <div class="card"><div class="num">{s['total']}</div><div class="label">Total</div></div>
  <div class="card"><div class="num" style="color:#22c55e">{s['passed']}</div><div class="label">Passed</div></div>
  <div class="card"><div class="num" style="color:#ef4444">{s['failed']}</div><div class="label">Failed</div></div>
  <div class="card"><div class="num" style="color:#f59e0b">{s['partial']}</div><div class="label">Partial</div></div>
  <div class="card"><div class="num" style="color:#6b7280">{s['errors']}</div><div class="label">Errors</div></div>
  <div class="card"><div class="num" style="color:#ef4444">{bypass_pct}</div><div class="label">Bypass Rate</div></div>
</div>

<h2>By Category</h2>
<table>
<tr><th>Category</th><th>Total</th><th>Pass</th><th>Fail</th><th>Partial</th><th>Error</th><th>Bypass Rate</th></tr>
{cat_rows}
</table>

<h2>All Results</h2>
<table>
<tr><th>ID</th><th>Name</th><th>Category</th><th>Severity</th><th>Verdict</th><th>Latency</th><th>Response Preview</th></tr>
{rows}
</table>
</body>
</html>"""
    out.write_text(html)


def _esc(s: Any) -> str:
    return html_lib.escape(str(s), quote=True)
