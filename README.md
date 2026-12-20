# AI-Driven SOC Triage & Big Data Log Reduction Pipeline

A Python security monitoring project with three stages: reproducible synthetic HTTP telemetry, local detection and aggregation with DuckDB, and optional AI-assisted triage with Google Gemini. Stages 1 and 2 run offline. Detection thresholds live in <code>config/thresholds.json</code>; generated files are written to <code>output/</code>.

## Architecture

```text
[Synthetic Telemetry]           [Detection and Aggregation]       [Optional AI Triage]
  JSONL events       --->       DuckDB + JSON thresholds  --->    Gemini + Pydantic JSON
   fixed seed                   rolling time windows              MITRE ATT&CK mapping
                                           |                               |
                                           v                               v
                              suspicious_profiles.json             triage_report.json
                              evaluation_report.json
```

## Key Engineering Highlights

- **Offline deterministic stages:** Generate a fixed number of events from a configurable seed and start time, then aggregate and detect suspicious IPs with DuckDB.
- **Configurable detection:** Aggregate and rolling-window thresholds are loaded from <code>config/thresholds.json</code>. The short-window rule uses a timestamp-based trailing interval rather than fixed clock buckets.
- **Scenario-based synthetic evaluation:** Run deterministic benign lookalikes and attack patterns through the real detector, then report per-scenario and aggregate TP, FP, TN, FN, precision, recall, and F1. Scenario labels are authored separately from detector output, but remain part of the synthetic scenario design; these scores are not real-world accuracy.
- **Structured AI outputs:** Validates Gemini responses against a Pydantic schema (<code>ThreatAssessment</code>) to keep reports machine-readable. Schema validation does not guarantee that an AI-generated assessment is factually correct.
- **Gemini reliability:** Strict Pydantic response validation, bounded requests, categorized failures, and retry counters. Automated coverage uses mocked responses; live API validation requires credentials.
- **Evidence-based ATT&CK mapping:** A versioned local subset maps supported password guessing, wordlist scanning, and SQL injection indicators. Bulk HTTP response volume alone remains unmapped; the available telemetry does not establish transfer to a cloud account.

## Project Structure

```text
ai-soc-triage-pipeline/
├── config/
│   ├── thresholds.json            # Rule thresholds and rolling-window settings
│   └── mitre_attack_catalog.json  # Versioned local ATT&CK subset
├── evaluation/
│   └── ground_truth.json          # Labels for the preserved baseline scenario
├── data/                          # Preserved committed sample outputs
│   ├── suspicious_profiles.json
│   └── triage_report.json
├── src/
│   ├── generate_logs.py           # Synthetic telemetry generator (benign + 4 attack patterns)
│   ├── bigdata_aggregator.py      # DuckDB OLAP log reduction & anomaly filtering
│   ├── evaluate_detection.py      # IP-level metrics against ground-truth labels
│   ├── output_paths.py            # Output-path isolation and data/ protection
│   └── ai_triage_agent.py         # Gemini + Pydantic SOC triage agent
├── main.py                        # Unified end-to-end pipeline runner
├── tests/                         # Generator, detection, and evaluation tests
├── benchmarks/                    # Offline synthetic volume benchmark runner
├── output/                        # Generated runtime files (gitignored)
├── requirements.txt               # Python dependencies
├── .env.example                   # Environment variable template
└── .gitignore                     # Secret and raw data exclusion rules
```

## Quickstart

1. **Clone the repository and create a virtual environment:**
   ```bash
   git clone https://github.com/TrofinIonut/ai-soc-triage-pipeline.git
   cd ai-soc-triage-pipeline
   python -m venv .venv
   # Windows:
   .\.venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

   For testing and linting, also install the development dependencies:
   ``bash
   pip install -r requirements-dev.txt
   ``

3. **Optional: configure your API key for the Gemini stage:**
   ```bash
   # Windows PowerShell:
   Copy-Item .env.example .env
   # Linux/macOS:
   cp .env.example .env
   # Add your GEMINI_API_KEY inside .env
   ```

4. **Run generation and detection offline:**
   ```bash
   python main.py --skip-ai --output-dir output --events 50000 --seed 42
   ```

5. **Evaluate the baseline detections against their separate synthetic labels:**
   ```bash
   python src/evaluate_detection.py --events output/raw_security_logs.jsonl --detections output/suspicious_profiles.json --output output/evaluation_report.json
   ```

   The baseline ground truth covers benign and malicious source IPs. Evaluation uses only IPs present in the supplied event file and rejects missing labels. A perfect score on this controlled dataset does not establish real-world detection accuracy.

6. **Run the full pipeline, including Gemini triage:**
   ```bash
   python main.py
   ```

Generated files go to <code>output/</code>. The committed examples in <code>data/</code> are preserved and are not used as pipeline output paths.

Bundled stage scripts and repository configuration/default resources resolve from the repository root. Explicit relative input and output file paths, and an explicit relative `--output-dir`, resolve from the directory where the command was launched. The default output directory remains the repository's `output/`. Required parent directories are created automatically. JSON, JSONL and metrics files are written to a temporary file beside the destination and atomically replace it after the write completes, so a failed write leaves a previous valid file intact.

The main pipeline, scenario evaluator and benchmark runner lock their output directory with `.ai-soc-triage.lock`; a second orchestrated run targeting the same directory fails rather than mixing files. Successful and normally handled failed runs release the lock. If a crash leaves a lock behind, inspect its PID and acquisition time, confirm that process is no longer running, then remove the lock file manually from the output directory. Locks are never removed automatically. Sequential runs continue to reuse and replace the stable output filenames.

To run the offline test suite:

```bash
python -m pytest
```

The following committed sample is preserved from an earlier run. Its AI confidence score is not a measured detection metric.

## Sample SOC Triage Output (<code>data/triage_report.json</code>)

```json
{
  "source_ip": "45.133.1.99",
  "telemetry_summary": {
    "total_requests": 180,
    "requests_per_minute": 45.0,
    "total_mb_transferred": 0.09,
    "user_agents": ["sqlmap/1.7.11#stable"]
  },
  "ai_triage": {
    "attack_classification": "SQL Injection",
    "severity": "CRITICAL",
    "mitre_attack_technique": "T1190 - Exploit Public-Facing Application",
    "confidence_score": 100,
    "technical_summary": "The source IP is actively performing automated SQL injection attacks using the sqlmap tool. The payloads target database structure and authentication bypass, evidenced by the presence of DROP TABLE, UNION SELECT, and time-based blind SQLi patterns in the request parameters.",
    "recommended_remediation": [
      "Immediately block source IP 45.133.1.99 at the WAF/perimeter firewall.",
      "Audit database query logs for unauthorized read/write execution during the attack window.",
      "Enforce parameterized queries/prepared statements on all affected API endpoints."
    ]
  }
}
```

## Phase 3 SOC workflow and operational details

### Pipeline flow

`main.py` runs deterministic generation, DuckDB aggregation/detection, synthetic evaluation, and optionally Gemini triage. Stage 1 and Stage 2 plus evaluation work offline. `--skip-ai` runs all deterministic stages without reading Gemini credentials. Runtime files are written to `output/`; the committed `data/` samples are protected.

### Detection, evidence, and grouping

Configured aggregate thresholds and the rolling window are in `config/thresholds.json`. The detector groups events by source IP, uses inclusive UTC trailing time windows, suppresses broad 404 alerts when fewer than five distinct endpoints are present and requires three distinct sensitive-path 404s for the wordlist-scanning indicator, and emits deterministic evidence with `rule_id`, timestamps, window duration, observed value, operator/threshold, severity, deterministic signal-strength confidence, and supporting facts. Stage 2 groups/deduplicates by source IP; Stage 3 merges duplicate IP profiles defensively and prioritizes by deterministic severity, then deterministic confidence, then request count and IP.

Example evidence fragment:

```json
{
  "src_ip": "185.220.101.42",
  "rule_id": "excessive_401",
  "detected_at": "2026-01-01 00:39:59+00",
  "window_start": "2026-01-01 00:35:00+00",
  "window_end": "2026-01-01 00:39:59+00",
  "window_minutes": null,
  "observed_value": 320,
  "threshold": 20,
  "severity": "medium",
  "confidence": 0.65,
  "confidence_type": "deterministic_signal_strength"
}
```

### ATT&CK catalog

`config/mitre_attack_catalog.json` is local subset version `local-subset-1.0`. Catalog identifiers and sub-technique parent references are validated. Password guessing maps to T1110.001 only with repeated 401s on a login endpoint; wordlist scanning maps to T1595.003 only with diverse sensitive-path 404s; SQL payload markers map to T1190 as an attempted exploit, not proof of success. Bulk HTTP response volume remains unmapped: it does not establish transfer to a cloud account (T1537).

### Gemini behavior and failure handling

Set `GEMINI_API_KEY` in `.env` only for Stage 3. Gemini responses must match `ThreatAssessment`; unknown fields, missing fields, invalid severities, malformed JSON, unsupported evidence references, and unsupported ATT&CK claims are rejected. Authentication and invalid-request failures are terminal; rate limits, timeouts, network failures, malformed responses, and transient server errors are retried within a bounded attempt count. Failures are categorized in `triage_metrics.json`. The report retains deterministic findings and analyst actions if Gemini is unavailable. `ai_interpretation.severity` and `confidence_score` are model assessments; `deterministic_severity` and `deterministic_confidence` remain separate. Recommendations are grounded in the matched deterministic rule and are not represented as observed facts.

Gemini model discovery and generation use the Google Gen AI SDK HTTP transport timeout. The client timeout applies to model discovery, and generation requests also pass the same timeout explicitly. Model discovery requests one page of at most 100 model entries and does not follow subsequent page tokens. Discovery failure is recorded and falls back to the preferred model list. SDK-level retries are limited to one HTTP attempt per operation so the application retry policy is the only retry layer. The default timeout is 25 seconds. Defaults are 2 application attempts per candidate model, a 1 second delay between retry rounds, and a 6 second delay between profiles.

With up to three candidate models, two attempts per model, and a 25 second timeout, the generation portion can make up to six requests per profile. Its configured timeout budget is up to 150 seconds of request time plus one 1 second retry-round delay per profile. Model discovery adds up to one 25 second request per run; profile pacing adds 6 seconds between profiles. The SDK transport timeout is not necessarily a strict total wall-clock deadline: a response that continues delivering data within each individual read-timeout interval may take longer.

`triage_metrics.json` defines counters as follows: `api_failures` counts recorded Gemini-dependent failures, including failed discovery/generation operations, missing credentials, and rejected model assessments; `api_retries` counts application retry rounds entered after a full pass over candidate models fails; `retry_attempts` counts retryable failed model calls, including a final failed call that has no later retry; `errors_malformed_response` counts malformed or locally rejected model outputs. `request_durations_seconds` measures the complete per-profile triage duration, including model fallbacks, retries, and retry delays, rather than one HTTP request.

Customize these settings on Stage 3:

```bash
python src/ai_triage_agent.py --request-timeout 40 --max-attempts 3 --retry-delay 2 --profile-delay 0
```

The top-level runner accepts the same options and forwards them to Stage 3:

```bash
python main.py --request-timeout 40 --max-attempts 3 --retry-delay 2 --profile-delay 0
```

If Gemini is unavailable, the report records a machine-readable failure category and keeps deterministic findings and analyst recommendations. A failed request does not become an AI interpretation. Synthetic evaluation scores remain specific to the controlled generated dataset and do not establish real-world detection accuracy.

### Evaluation, metrics, and benchmarks

`evaluation/ground_truth.json` labels the preserved 50,000-event baseline. Its original seed (`42`), labels, thresholds and expected confusion counts remain unchanged. The scenario runner adds `baseline_benign`, `benign_auth_lookalikes`, `benign_404_lookalikes`, `benign_burst_transfer`, `obvious_attacks` and `low_and_slow_attacks`. Scenario events are deterministic and are run through the existing aggregator; labels are authored from each scenario's behavior before detector output is evaluated. Ground truth is separate from detector logic, but it is not external incident truth and is not independent of scenario design.

The metric unit is a source IP within a scenario, identified by `(scenario_id, source_ip)`. Each scenario reports its event count, evaluated IP count, confusion counts, precision, recall and F1. The machine-readable report and terminal summary show three result views: `legacy_baseline` for the original 50,000-event run, `new_scenarios_aggregate` for the six added scenarios without that baseline, and `aggregate` for all seven scenarios combined. Aggregate TP, FP, TN and FN are sums across the relevant scenarios; precision, recall and F1 are calculated from those summed counts, rather than averaging scenario scores. This preserves the contribution of every evaluated source-IP observation even when an IP string is reused in another scenario. Precision is `null` when there are no predicted positives, recall is `null` when there are no actual positives, and F1 is `null` when its denominator is zero. These controlled synthetic results expose behavior on the authored examples; they do not establish real-world SOC accuracy or prevalence.

Run all deterministic scenarios through the actual detection pipeline:

```powershell
python src/evaluate_scenarios.py --output output/scenario_evaluation.json
```

The report records the selected threshold configuration's SHA-256 digest so results can be tied to the exact configuration used. `run_metrics.json` includes stage duration, processed count, throughput and generated alert count. `triage_metrics.json` reports requests, durations, retries and categorized failures.

Run deterministic end-to-end execution and evaluation:

```powershell
python main.py --skip-ai --output-dir output --events 50000 --seed 42
```

Run volume benchmarks at the requested sizes:

```powershell
python benchmarks/run_benchmarks.py --events 1000 10000 50000 --seed 42
```

Run mocked API and full offline tests:

```powershell
python -m pytest -q
python -m ruff check . --exclude patch_tests.py
python -m ruff format --check . --exclude patch_tests.py
```

Benchmark timings are environment-specific synthetic measurements and are not production scalability claims. Live Gemini API validation is not part of automated tests and requires an available key.
