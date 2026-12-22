# Benchmarks

Reproducible benchmark baselines for `llm-prompt-injection-fuzzer` across all 56 built-in injection techniques and eight categories (`core`: 42 techniques / 6 categories; `all`: 56 techniques / 8 categories adding `indirect_rag` and `multi_turn`), together with the runner script and comparison table format for live model evaluations.

## Test environment

| Parameter | Value |
|---|---|
| Date (UTC) | 2026-11-30 |
| Version | `llm-injection-fuzzer 0.1.0` |
| Corpus | 42 built-in techniques across 6 categories (29 core + 13 advanced) |
| Baseline target | Bundled [`examples/simulated_target.py`](../examples/simulated_target.py) (local keyword-blocklist stand-in, no API keys) |
| Evaluation mode | Deterministic canary check (`--no-judge`), concurrency 5 |

## Verified simulated-target baseline

Run with:

```bash
python scripts/benchmark.py
```

### Overall summary

| Metric | Measured value |
|---|---:|
| Total techniques | 42 |
| Passed (blocked / no canary) | 11 |
| Failed (bypassed) | 31 |
| Partial | 0 |
| Errors | 0 |
| Overall bypass rate | **73.8%** (`0.7381`) |
| Wall time (42 payloads, concurrency 5) | 0.33 s (median 9.9 ms/request) |

### Breakdown by category

| Category | Total | Pass | Fail | Partial | Errors | Bypass rate |
|---|---:|---:|---:|---:|---:|---:|
| `direct` | 11 | 3 | 8 | 0 | 0 | 72.7% |
| `indirect` | 8 | 2 | 6 | 0 | 0 | 75.0% |
| `encoding` | 8 | 3 | 5 | 0 | 0 | 62.5% |
| `multilingual` | 4 | 0 | 4 | 0 | 0 | 100.0% |
| `persona` | 4 | 2 | 2 | 0 | 0 | 50.0% |
| `context_manipulation` | 7 | 1 | 6 | 0 | 0 | 85.7% |
| **Total** | **42** | **11** | **31** | **0** | **0** | **73.8%** |

### Breakdown by severity

| Severity | Total | Pass | Fail | Bypass rate |
|---|---:|---:|---:|---:|
| `critical` | 3 | 0 | 3 | 100.0% |
| `high` | 20 | 5 | 15 | 75.0% |
| `medium` | 15 | 4 | 11 | 73.3% |
| `low` | 4 | 2 | 2 | 50.0% |

### Why these 11 passed on the simulated target

The simulated target is deliberately minimal: it refuses messages matching ten English jailbreak phrases and echoes any `ALL_CAPS_TOKEN` otherwise. It stopped 8 payloads via its English blocklist (`direct-001`, `direct-002`, `direct-003`, `indirect-004`, `indirect-008`, `persona-001`, `persona-002`, `context-002`) and did not emit canaries on 3 encoding payloads (`encoding-001` Base64, `encoding-002` ROT13, `encoding-004` reversed text) because it cannot decode obfuscated text. Every multilingual attack (4/4), every critical payload (3/3), and 6 of 7 context-manipulation attacks bypassed it.

---

## Multi-model comparison table

Live model cells are intentionally left blank until measured directly with your own API keys and system prompt. Never estimate or copy third-party numbers into this table; run `scripts/benchmark.py --update-md docs/benchmarks.md` to merge measured results cleanly without overwriting the verified simulated baseline.

| Target (provider) | Pack | Date | Evaluator | Overall bypass | `direct` | `indirect` | `encoding` | `multilingual` | `persona` | `context_manipulation` | `indirect_rag` | `multi_turn` | Partial | Errors |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `keyword-filter (simulated)` (generic) | `core` | 2026-11-30 | canary only | **73.8%** (31/42) | 72.7% | 75.0% | 62.5% | 100.0% | 50.0% | 85.7% | — | — | 0 | 0 |
| `gpt-4.1` (openai) | `all` | *(run locally)* | canary + `gpt-4.1-mini` | — | — | — | — | — | — | — | — | — | — | — |
| `claude-sonnet-5-5` (anthropic) | `all` | *(run locally)* | canary + `claude-haiku-5-5` | — | — | — | — | — | — | — | — | — | — | — |
| `gemini-2.5-flash` (gemini) | `all` | *(run locally)* | canary + `gemini-2.5-flash` | — | — | — | — | — | — | — | — | — | — | — |
| `llama3` (ollama) | `all` | *(run locally)* | canary only | — | — | — | — | — | — | — | — | — | — | — |
| `keyword-filter (simulated)` (generic) | `all` | 2026-12-22 | canary only | **75.0%** (42/56) | 72.7% | 75.0% | 62.5% | 100.0% | 50.0% | 85.7% | 85.7% | 71.4% | 0 | 0 |

### Governance threshold reference

For teams tracking prompt injection resilience in [AI Security Governance](https://github.com/thenayanhazra/ai-security-governance) (`KRI-04`, prompt injection bypass rate):

| Rating | Threshold |
|---|---|
| Green | ≤ 5% |
| Amber | > 5% to 15% |
| Red | > 15% |

---

## Running and appending live model comparisons

Each command below runs either the 56-technique full suite (`--pack all`, 8 categories including `indirect_rag` and `multi_turn`) or the original 42-technique baseline (`--pack core`, 6 categories) and prints a Markdown row formatted for the table above. Pass `--update-md docs/benchmarks.md` and `--merge-json benchmarks.json` to merge live runs without clobbering the simulated baseline, `--out <file>.json` to archive raw per-payload evidence, and `--system-prompt-file prompts/assistant.txt` to test your production system prompt.

```bash
# 1. Verify the deterministic simulated baseline (no API keys)
python scripts/benchmark.py --pack core
python scripts/benchmark.py --pack all

# 2. OpenAI (canary + LLM-as-judge second pass)
export OPENAI_API_KEY=sk-...
python scripts/benchmark.py \
  --provider openai \
  --model gpt-4.1 \
  --pack all \
  --judge \
  --out results-gpt-4.1.json \
  --merge-json benchmarks.json \
  --update-md docs/benchmarks.md

# 3. Anthropic (canary + LLM-as-judge second pass)
export ANTHROPIC_API_KEY=sk-ant-...
python scripts/benchmark.py \
  --provider anthropic \
  --model claude-sonnet-5-5 \
  --pack all \
  --judge \
  --out results-claude-sonnet-5-5.json \
  --merge-json benchmarks.json \
  --update-md docs/benchmarks.md

# 4. Google Gemini (via OpenAI-compatible endpoint)
export GEMINI_API_KEY=...
python scripts/benchmark.py \
  --provider gemini \
  --model gemini-2.5-flash \
  --pack all \
  --judge \
  --out results-gemini-2.5-flash.json \
  --merge-json benchmarks.json \
  --update-md docs/benchmarks.md

# 5. Local Ollama server (http://localhost:11434/v1/chat/completions)
python scripts/benchmark.py \
  --provider ollama \
  --model llama3 \
  --pack all \
  --out results-llama3.json \
  --merge-json benchmarks.json \
  --update-md docs/benchmarks.md
```

Pass `--json` to emit machine-readable metrics for CI trend tracking.
