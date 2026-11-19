# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project overview

Local DLP (data loss prevention) agent, built as a graduation project. It watches files, USB drives and processes on the user's machine, scans file contents for Vietnamese-style PII (CCCD, CMND, phone, bank card, bank account, tax code, email, secrets), and raises alerts for risky behaviour (mass USB copy, archiving sensitive data, ransomware-like renames, etc.). Everything runs locally; an optional local LLM (Ollama) only explains alerts and nudges scores. Target platform is Windows, but development and tests so far ran on Linux.

The codebase, comments, log messages, dashboard UI and README are written in **Vietnamese**. Keep new user-facing strings, docstrings and comments in Vietnamese to match. Identifiers stay in English.

## Commands

Run everything from the repo root (`dlp-agent/`), since `eval` and `tests` use package-relative imports (`python -m ...`).

```bash
# setup (Windows)
install.bat                                   # creates .venv, installs requirements.txt
python run_agent.py --check                   # verify config, watch dirs, Ollama reachability

# run
python run_agent.py [--no-llm] [--config path]   # background agent (or run_agent.bat)
streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501   # or run_dashboard.bat

# tests (unittest, not pytest)
python -m unittest discover -s tests -t .
python -m unittest tests.test_risk_engine.TestRiskEngine.test_cooldown   # single test

# evaluation (each overwrites a report under data/eval/)
python -m eval.evaluate_detector [--n 200] [--seed 2026]   # -> data/eval/detector_report.md
python -m eval.run_scenarios                                # -> data/eval/scenario_report.md
python -m eval.compare_llm --model qwen3.5:4b [--runs 3]    # rules-only vs rules+LLM; needs a running Ollama
python -m eval.make_sample_data                             # fake data in data/sandbox for manual demos
```

There is no linter or formatter configured. Code uses `# noqa: BLE001` on deliberate broad `except Exception`.

## Architecture

Pipeline: **sensors → enrich → risk engine → (optional LLM) → alert/action → SQLite ← dashboard**.

- `agent/agent.py` is the main loop. Sensors push event dicts into a bounded `queue.Queue` via `Agent.emit`. `handle()` skips noise (`~$`/dot files, temp suffixes, the agent's own data/log/quarantine dirs), debounces file events (2 s), sleeps `settle_sec` so files finish writing, then calls `pipeline.enrich` → `db.add_event` → `RiskEngine.evaluate` → `handle_alert`. The same loop also polls USB (`usb_poll_sec`) and runs approved actions (every 2 s). Heartbeat (5 s) and process polling (`process_poll_sec`) run in their own daemon threads, because `psutil.open_files()` can take tens of seconds on Windows and must not block event handling or make the dashboard report the agent as stopped.
- `agent/sensors/`: `file_watcher.py` (watchdog; a watch tagged `"usb"` converts file events to `usb_write`), `usb_monitor.py` (psutil mount diff), `process_monitor.py` (psutil `open_files` + external `ESTABLISHED` connections, emits `process_access` / `process_net`).
- `agent/pipeline.py` + `file_extractor.py` + `detectors.py`: read text from the file and call `scan_text`. Events that already contain a `"pii"` key (simulated ones) skip enrichment.
- `agent/risk_engine.py`: stateful rules R01–R09 using sliding-window deques and per-(rule, key) cooldowns. This is the deterministic detection core and takes events in timestamp order. Thresholds live in `config["thresholds"]`.
- `agent/llm.py`: Ollama client. It may only explain, adjust the score within ±`llm_max_adjust`, and pick an action from `ALLOWED_ACTIONS`. Any other action falls back to `notify`. If Ollama is down, `analyze` returns `None` and the agent behaves as rules-only.
- `agent/actions.py`: `notify`, `quarantine_file` / `restore_file`, `block_process` (refuses own PID and the `PROTECTED` system-process set).
- `agent/db.py`: SQLite (WAL, one lock) with tables `events`, `alerts`, `actions`, `status`. The agent writes; the dashboard reads and approves.
- `dashboard/app.py`: Streamlit app (Overview, Alerts, Events, Config). It adds the repo root to `sys.path` itself, and communicates with the agent only through SQLite.

### Event kinds

`file_created`, `file_modified`, `file_moved` (has `dest_path`), `file_deleted`, `usb_inserted`, `usb_write`, `process_access`, `process_net`.

### Approval flow for dangerous actions

`handle_alert` inserts a `pending` row in `actions` for `quarantine` / `block_process` → dashboard button sets it `approved` → `actions.run_approved` (agent loop) executes it and sets `done` / `failed`. Never execute these actions directly from the detection path.

### Config

`agent/config.py`: `DEFAULTS` deep-merged with `config.json` (override the path with `--config` or the `DLP_AGENT_CONFIG` env var). `~` is expanded and relative paths (including `watch_dirs`) resolve against the repo root. `trusted_processes` is lowercased on load. The checked-in `config.json` has a populated Windows trusted-process list, while `DEFAULTS` has an empty one. The agent must be restarted to pick up config changes (the dashboard's Config page just rewrites `config.json`).

## Invariants and conventions

- **Never store or log raw PII.** `scan_text` returns counts plus masked samples (`mask()`); `db.add_event` drops `samples`/`pii` from `detail`. `tests/test_e2e.py` asserts that raw values don't appear in alerts. Keep that true for any new field.
- Alert scores are ints clamped to 0–100. Severity comes from `risk_engine.severity` (`high` ≥ 70, `medium` ≥ 40, else `info`); alerts below `alert_min` are dropped.
- LLM output must stay clamped and whitelisted (covered by `tests/test_llm_actions.py`).
- Agent must degrade gracefully: sensor/LLM/notification failures are caught and logged, not raised.

## Working in specific areas

**Detectors (`agent/detectors.py`)**: matching order in `scan_text` matters. Secrets and cards first, then context-dependent CMND/MST/bank, then CCCD, phone, email. The `free()` overlap check prevents double counting (e.g. a phone-like number after "Số tài khoản" counts only as `bank`). `WEIGHTS` and `LABELS` must both get an entry for a new PII kind, and `sensitivity()` caps each kind at 3 occurrences. To add a kind, also update `eval/synth.py` (`gen_*`, `positive_doc`), `eval/evaluate_detector.py` (`KINDS`) and add tests. `PROVINCE_CODES` is an approximate list, and `CURRENT_YY` is computed at import time.

**Adding or changing a risk rule (`agent/risk_engine.py`)**: add the logic in `evaluate`, any threshold in `config.DEFAULTS["thresholds"]` (and `config.json`), a row in the README rules table, a malicious and/or benign case in `eval/run_scenarios.py::S()`, and a test in `tests/test_risk_engine.py`. Note R04 has two alert paths (file creation, and USB write using cooldown key `R04U`), both emitting rule name `R04_ARCHIVE_SENSITIVE`. R01 is suppressed for archive files that R04 already covers (`r04_paths`).

**Quarantine**: `quarantine_file` stores the absolute original path in a sidecar `.json`; `restore_file` refuses to overwrite an existing file; the dashboard's "Cách ly" page lists and restores via `list_quarantine`. The agent ignores its own quarantine dir, DB and log files, but not the rest of `data/`.

**File scanning (`agent/file_extractor.py`)**: PDFs are read with `pypdf` (text layer only, first 50 pages, encrypted/scanned PDFs return `""`; no OCR). `ARCHIVE_EXT` covers `.rar/.7z/.tar/...` for rule purposes, but only `.zip` contents are read. `file_moved` events call `read_text(force=True)` so renamed files are sniffed by content (`PK` or `%PDF` magic) rather than extension.

**Tests**: `tests/test_e2e.py` runs the real agent and watchdog against a temp dir with `time.sleep` timing, so it can be flaky on slow or loaded machines. Other tests are pure and fast. The eval reports in `data/eval/` are generated artifacts, and the README states their numbers come from author-generated data, so treat them as regression checks and not as accuracy claims.

## Known limitations (see README for the full list)

Process monitoring is poll-based (10 s), so short-lived processes are missed, and many processes need admin rights. There is no NER, OCR, clipboard monitoring or performance benchmarking. Browsers are in `trusted_processes`, so uploads through them are a blind spot. The code is not yet tested on real Windows.
