# AI SOC Triage and Detection Pipeline

[![CI](https://github.com/TrofinIonut/ai-soc-triage-pipeline/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/TrofinIonut/ai-soc-triage-pipeline/actions/workflows/ci.yml)

A reproducible Python project for generating synthetic HTTP security telemetry, detecting suspicious source IPs with DuckDB and explainable rules, and optionally enriching deterministic findings with Gemini. The offline pipeline, scenario evaluator, and benchmark do not require API credentials.

## The problem

SOC teams need to reduce high-volume telemetry into a smaller set of explainable leads. This project demonstrates that workflow on controlled synthetic data: aggregate events by source IP, apply configurable rules, preserve evidence for each finding, and produce structured outputs that can be inspected or evaluated.

## Capabilities

- Seeded generation of benign traffic and four synthetic attack patterns.
- DuckDB aggregation and timestamp-based five-minute burst detection.
- Configurable thresholds, deterministic detection evidence, and a validated local MITRE ATT&CK subset.
- Optional schema-validated Gemini triage with bounded timeouts, retry accounting, and deterministic findings retained on AI failure.
- A separate legacy baseline evaluator and authored multi-scenario evaluation suite.
- Repeated generation/detection benchmarks with warm-ups, summary statistics, and JSON output.
- Atomic output writes and an output-directory lock for orchestrated runs.

## Architecture and data flow

```mermaid
flowchart LR
  subgraph Runtime[Offline pipeline with optional AI]
    G[Seeded synthetic event generator] --> J[JSONL event data]
    J --> D[DuckDB aggregation by source IP]
    C[Threshold configuration] --> D
    D --> R[Deterministic aggregate and rolling-window rules]
    R --> E[Evidence records]
    A[Local ATT&CK subset] --> M[Evidence-supported ATT&CK mapping]
    E --> M
    M --> P[Structured suspicious profiles]
    P --> O[Profiles, evaluation report, and run metrics]
    P -. optional .-> AI[Gemini triage with Pydantic validation]
    AI --> T[Triage report and API metrics]
  end

  subgraph Evaluation[Separate synthetic evaluation flow]
    S[Authored deterministic scenarios] --> SJ[Scenario JSONL events]
    SJ --> SD[Same DuckDB detector]
    B[Legacy baseline events] --> SD
    SC[Threshold configuration] --> SD
    SD --> SE[Scenario and baseline detections]
    L[Authored scenario ground truth] --> EV[Evaluator]
    BL[Legacy baseline ground truth] --> EV
    SE --> EV
    EV --> ER[Per-scenario and aggregate metrics]
  end
```

Detection receives events and threshold configuration. Evaluation labels are kept outside the detector and are joined only when the evaluator calculates metrics. The normal pipeline writes `output/raw_security_logs.jsonl`, `output/suspicious_profiles.json`, `output/evaluation_report.json`, and `output/run_metrics.json`. The optional Gemini stage additionally writes a triage report and `triage_metrics.json`.

Bundled scripts and defaults resolve from the repository root. Explicit relative input/output paths resolve from the caller's current directory, and absolute paths remain absolute. Output parent directories are created as needed; writes under the committed `data/` directory are refused. Reports are written to sibling temporary files and atomically replace their destination. The main pipeline, scenario evaluator, and benchmark runner share an exclusive `.ai-soc-triage.lock` convention. A stale lock is never removed automatically; verify its recorded process is gone before removing it manually. Standalone stage commands do not acquire this orchestration lock.

## Detection and ATT&CK evidence

The detector groups events by source IP and applies the values in [`config/thresholds.json`](config/thresholds.json): more than 20 HTTP 401 responses, more than 20 HTTP 403/500 responses, more than 30 HTTP 404 responses subject to endpoint diversity, more than 50 MB transferred, or more than 100 requests in any trailing five-minute window. These values are tuned to the synthetic generator and are not production recommendations.

Rules emit evidence with observed values, thresholds, time windows, severity, and supporting facts. The local ATT&CK catalog maps only supported evidence combinations:

- Repeated 401s on a login endpoint to password guessing (T1110.001).
- At least three distinct sensitive-path 404s to wordlist scanning (T1595.003).
- Observed SQL injection payload markers to attempted exploitation of a public-facing application (T1190).

These mappings describe supported behavior, not proof of compromise. Bulk HTTP response volume is not mapped to cloud-account exfiltration because the telemetry does not establish that behavior.

## Installation

Use Python 3.11, 3.12, or 3.13. The CI workflow tests all three versions.

```bash
git clone https://github.com/TrofinIonut/ai-soc-triage-pipeline.git
cd ai-soc-triage-pipeline
python -m venv .venv
```

Activate the environment for your platform, then install runtime dependencies and, when developing, the test and lint tools:

PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

```bash
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
```

Gemini is optional. Only the AI stage needs `GEMINI_API_KEY`; copy `.env.example` to `.env` and add a key if you want to run that stage. Never commit `.env`.

## Reproducible offline demonstration

From the repository root, run the real generator, detector, and legacy baseline evaluator without Gemini:

```bash
python main.py --skip-ai --output-dir output --events 50000 --seed 42
```

Inspect the generated JSONL events and deterministic findings in `output/raw_security_logs.jsonl` and `output/suspicious_profiles.json`. The run also writes the baseline evaluation to `output/evaluation_report.json`. The committed examples under `data/` are not used as output paths.

Run the scenario evaluator separately:

```bash
python src/evaluate_scenarios.py --output output/scenario_evaluation.json
```

The scenario evaluator sends each authored event set through the same detection engine and applies its separate labels afterward. Commands run from another directory can use an absolute script path; an explicit relative output path is interpreted from the directory where the command was launched.

## Evaluation methodology and results

The legacy evaluation labels the preserved 50,000-event baseline. The new suite adds six deterministic scenarios: benign baseline activity, authentication lookalikes, 404 lookalikes, burst/download lookalikes, obvious attacks, and low-and-slow attacks. Both flows use the actual detector. Ground-truth labels do not enter detector input.

The evaluation unit is a **source IP within a scenario**, represented by `(scenario_id, source_ip)`. Labels for the new scenarios are authored from their synthetic behavior and are not independently validated incident truth. The legacy baseline and new suite have different roles: the baseline preserves the original reference run, while the new suite deliberately exercises false positives and false negatives. The combined view includes the baseline once. Aggregate confusion counts are summed before precision, recall, and F1 are calculated.

| Result view | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy 50,000-event baseline | 4 | 0 | 215 | 0 | 1.000 | 1.000 | 1.000 |
| New scenario suite only | 4 | 4 | 10 | 2 | 0.500 | 0.667 | 0.571 |
| Combined | 8 | 4 | 225 | 2 | 0.667 | 0.800 | 0.727 |

These are results on controlled synthetic data. They do **not** estimate real-world SOC accuracy, prevalence, or operational value.

## Repeated benchmarks

Run three workloads with one warm-up and three measured repetitions per workload:

```bash
python benchmarks/run_benchmarks.py --events 1000 10000 50000 --seed 42 --repeats 3 --warmups 1
```

The terminal shows a human-readable summary and emits the full JSON report to stdout. The same report is atomically saved to `output/benchmarks/benchmark_report.json`. Each warm-up and measured sample uses a fresh temporary directory; temporary event and profile files are removed after that sample. Warm-up timings are not included in measurements or summaries. The fixed seed keeps generated content reproducible, while process startup, filesystem state, and OS caches can still affect timings.

Each stage time is a `time.perf_counter()` wall-clock measurement around its child process, including interpreter startup and writing its output. Total pipeline time is measured around generation plus aggregation/detection and includes the small orchestration interval between them. Throughput divides the event count by the corresponding measured stage duration. The report records each sample and mean, median, sample standard deviation, minimum, and maximum for durations and throughput. With one measured repetition, standard deviation is `null` because it cannot be estimated. Memory metrics are omitted: this project has no configured cross-platform process-memory measurement tool, and Python allocation tracking would not represent total process memory.

### Measured results

The following values came from the command above in this workspace. Durations are mean ± sample standard deviation in seconds; throughput is the mean aggregation/detection events per second.

| Events | Generation (s) | Aggregation/detection (s) | Two-stage total (s) | Detection throughput (events/s) |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.145890 ± 0.003175 | 0.272940 ± 0.007301 | 0.418831 ± 0.010341 | 3,666 |
| 10,000 | 0.186935 ± 0.001848 | 0.296188 ± 0.003180 | 0.483123 ± 0.004695 | 33,765 |
| 50,000 | 0.387590 ± 0.005521 | 0.360591 ± 0.002452 | 0.748181 ± 0.005050 | 138,666 |

Recorded environment: Python 3.13.14 on Windows 11 (`AMD64`). CPU model, RAM, and storage were not measured and are not inferred here. Results are short synthetic local timings, include child startup, and are machine-dependent; they do not establish production scalability. Exact samples and environment metadata are in the generated report.

## Optional Gemini triage

The offline path above is the recommended demonstration and makes no live Gemini request. To run optional AI triage, configure `GEMINI_API_KEY` and omit `--skip-ai`:

```bash
python main.py --output-dir output --events 50000 --seed 42
```

The deterministic findings remain the evidence source. Gemini output is schema-validated enrichment, not a detection verdict. Requests use bounded transport timeouts and application-managed retry limits; failures are categorized and retained in triage metrics. Automated tests mock Gemini and use local HTTP servers; the offline demo and benchmark never call it.

## Repository structure

```text
.
├── .github/workflows/ci.yml          # Python matrix: lint, format, tests
├── benchmarks/run_benchmarks.py      # Repeated offline workload benchmark
├── config/
│   ├── thresholds.json               # Aggregate and rolling-window rules
│   └── mitre_attack_catalog.json     # Validated local ATT&CK subset
├── data/                             # Preserved committed sample outputs
├── evaluation/ground_truth.json      # Legacy baseline labels
├── src/
│   ├── generate_logs.py              # Seeded event generator
│   ├── bigdata_aggregator.py         # DuckDB reduction and deterministic rules
│   ├── evaluate_detection.py         # Legacy baseline evaluator
│   ├── evaluation_scenarios.py       # Authored scenario inputs and labels
│   ├── evaluate_scenarios.py         # Scenario-suite evaluator
│   ├── ai_triage_agent.py            # Optional Gemini enrichment
│   └── output_paths.py               # Path, atomic-write, and lock helpers
├── tests/                            # Unit, integration, and offline API tests
├── main.py                           # End-to-end orchestrator
├── requirements.txt                  # Runtime dependencies
└── requirements-dev.txt              # Test and lint dependencies
```

## Validation

```bash
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
```

CI runs the same checks on pushes and pull requests targeting `main`. It does not need Gemini credentials.

## Limitations

- Telemetry and scenario ground truth are synthetic and intentionally controlled.
- Detection is source-IP-based, rule-based, and tuned to this generator; it is not a production-ready SOC detector.
- The evaluation counts IPs within scenarios, not events, incidents, or real-world populations.
- ATT&CK mappings describe evidence-supported behaviors, not successful attacks.
- Gemini is optional and its assessments may be incorrect even when they satisfy the output schema.
- Benchmark results do not include process-memory measurements and should only be compared under documented, similar environments.
