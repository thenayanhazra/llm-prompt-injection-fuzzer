# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-18

### Added
- **`indirect_rag`** (7 techniques) and stateful **`multi_turn`** crescendo (7 techniques) payload packs, expanding the built-in corpus to **56 techniques across 8 categories**.
- Sequential multi-turn conversation execution in `runner.py` with full backwards compatibility for single-turn providers.
- Named payload pack registry (`core`, `owasp-llm01`, `rag-indirect`, `multi-turn`, `all`), `--pack <name>` flag on `scan` and `run-config`, and `injection-fuzzer list-packs` CLI command.

## [0.2.0] - 2026-12-17

### Added
- **Bypass-rate CI gate (`--fail-threshold`)**: Added `--fail-threshold <float>` (0–100%) to `injection-fuzzer scan` and `injection-fuzzer run-config`, exiting non-zero when `bypass_rate * 100 > fail_threshold` (aligned with AI Security Governance `KRI-04` 5% Amber / 15% Red thresholds) while preserving the default exit-on-any-bypass behavior when omitted.
- **Hosted live sample report & GitHub Pages**: Generated a reproducible simulated-target baseline report under `docs/sample-report/` (`index.html`, `report.html`, `report.json`, `findings.sarif`) and added a 2-job SHA-pinned `.github/workflows/pages.yml` workflow.
- **Terminal demo SVG**: Added `docs/assets/terminal-demo.svg` showcasing a `scan` run with per-category bypass rates.
- **Opt-in PyPI trusted publishing**: Added `publish-pypi` job gated on `vars.ENABLE_PYPI_PUBLISH == 'true'` to `.github/workflows/release.yml`.

### Changed
- Exposed `__version__ = "0.2.0"` from `injection_fuzzer` and wired both CLI `--version` and SARIF 2.1.0 `tool.driver.version` to read it directly.

## [0.1.0] - 2026-11-30

### Added
- Initial release of LLM Prompt Injection Fuzzer with 42 built-in prompt injection payloads across 6 categories (`direct`, `indirect`, `encoding`, `multilingual`, `persona`, `context_manipulation`).
- Async providers for OpenAI, Anthropic, and generic OpenAI-compatible HTTP endpoints, canary-based evaluator with partial-compliance heuristics, and optional LLM-as-judge second pass (`--judge`).
- Structured JSON, self-contained HTML, and SARIF 2.1.0 reporters, custom YAML payload loader, bundled simulated keyword-filter target, and reproducible benchmark runner (`scripts/benchmark.py`).
