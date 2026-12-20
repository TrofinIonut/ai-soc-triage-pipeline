"""DuckDB aggregation and configurable rule-based IP detection."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import duckdb
from pydantic import BaseModel, Field

from mitre_mapping import load_catalog, map_evidence
from output_paths import (
    DEFAULT_OUTPUT_DIR,
    REPO_ROOT,
    atomic_write_text,
    ensure_distinct_paths,
    prepare_output_path,
    resolve_path,
)

DEFAULT_CONFIG_FILE = REPO_ROOT / "config" / "thresholds.json"
DEFAULT_INPUT_FILE = DEFAULT_OUTPUT_DIR / "raw_security_logs.jsonl"
DEFAULT_OUTPUT_FILE = DEFAULT_OUTPUT_DIR / "suspicious_profiles.json"
SUPPORTED_OPERATORS = {">", ">=", "<", "<=", "=="}
REQUIRED_AGGREGATE_RULES = {
    "auth_failures_401",
    "blocked_or_server_err",
    "not_found_404",
    "total_mb_transferred",
}


class AggregatedProfile(BaseModel):
    src_ip: str
    total_requests: int = Field(ge=0)
    requests_per_minute: float = Field(ge=0)
    auth_failures_401: int = Field(ge=0)
    blocked_or_server_err: int = Field(ge=0)
    not_found_404: int = Field(ge=0)
    total_mb_transferred: float = Field(ge=0)
    unique_endpoints: int = Field(ge=0)
    user_agents: list[str]
    sample_endpoints: list[str]
    rules_fired: list[str] = Field(default_factory=list)
    observed_start: str
    observed_end: str
    detections: list[dict[str, Any]] = Field(default_factory=list)


def _validate_rule(rule_name: str, rule: Any, section: str) -> None:
    if not isinstance(rule, dict):
        raise TypeError(f"Invalid config: {section}.{rule_name} must be an object")
    missing = {"threshold", "operator", "rationale"} - set(rule)
    if missing:
        raise ValueError(
            f"Invalid config: {section}.{rule_name} is missing {sorted(missing)}"
        )
    threshold = rule["threshold"]
    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not math.isfinite(threshold)
    ):
        raise ValueError(
            f"Invalid config: {section}.{rule_name}.threshold must be a finite number"
        )
    if (
        not isinstance(rule["operator"], str)
        or rule["operator"] not in SUPPORTED_OPERATORS
    ):
        raise ValueError(
            f"Invalid config: {section}.{rule_name}.operator must be one of "
            f"{sorted(SUPPORTED_OPERATORS)}"
        )
    if not isinstance(rule["rationale"], str) or not rule["rationale"].strip():
        raise ValueError(
            f"Invalid config: {section}.{rule_name}.rationale must be a non-empty string"
        )


def _load_config(config_file: str | Path = DEFAULT_CONFIG_FILE) -> dict[str, Any]:
    """Load and validate all detection thresholds from JSON."""
    config_path = resolve_path(config_file)
    if not config_path.exists():
        raise FileNotFoundError(
            f"Threshold config not found: {config_path}. "
            "Create config/thresholds.json with aggregate and short_window rules."
        )

    try:
        with config_path.open("r", encoding="utf-8") as file:
            config = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in threshold config {config_path}: {exc}"
        ) from exc

    if not isinstance(config, dict):
        raise TypeError(f"Invalid config: top level must be an object in {config_path}")

    aggregate = config.get("aggregate")
    short_window = config.get("short_window")
    if not isinstance(aggregate, dict):
        if "aggregate" not in config:
            raise ValueError(
                f"Invalid config: missing 'aggregate' object in {config_path}"
            )
        raise TypeError(
            f"Invalid config: 'aggregate' must be an object in {config_path}"
        )
    if not isinstance(short_window, dict):
        if "short_window" not in config:
            raise ValueError(
                f"Invalid config: missing 'short_window' object in {config_path}"
            )
        raise TypeError(
            f"Invalid config: 'short_window' must be an object in {config_path}"
        )

    missing_aggregate = REQUIRED_AGGREGATE_RULES - set(aggregate)
    if missing_aggregate:
        raise ValueError(
            f"Invalid config: missing aggregate rules in {config_path}: "
            f"{sorted(missing_aggregate)}"
        )
    for rule_name, rule in aggregate.items():
        _validate_rule(rule_name, rule, "aggregate")

    window_minutes = short_window.get("window_minutes")
    if (
        isinstance(window_minutes, bool)
        or not isinstance(window_minutes, int)
        or window_minutes <= 0
    ):
        raise ValueError(
            "Invalid config: short_window.window_minutes must be a positive integer"
        )
    if "requests_per_window" not in short_window:
        raise ValueError("Invalid config: short_window.requests_per_window is required")
    _validate_rule(
        "requests_per_window", short_window["requests_per_window"], "short_window"
    )
    return config


def _op(value: float, operator: str, threshold: float) -> bool:
    """Apply a validated comparison operator."""
    if operator == ">":
        return value > threshold
    if operator == ">=":
        return value >= threshold
    if operator == "<":
        return value < threshold
    if operator == "<=":
        return value <= threshold
    if operator == "==":
        return value == threshold
    raise ValueError(f"Unsupported operator: {operator}")


def _build_aggregate_query() -> str:
    return """
    SELECT
        src_ip,
        COUNT(*) AS total_requests,
        ROUND(
            COUNT(*) / GREATEST(
                EPOCH(MAX(event_ts) - MIN(event_ts)) / 60.0,
                0.1
            ), 2
        ) AS requests_per_minute,
        SUM(CASE WHEN status_code = 401 THEN 1 ELSE 0 END) AS auth_failures_401,
        SUM(CASE WHEN status_code IN (403, 500) THEN 1 ELSE 0 END)
            AS blocked_or_server_err,
        SUM(CASE WHEN status_code = 404 THEN 1 ELSE 0 END) AS not_found_404,
        ROUND(SUM(bytes_sent) / (1024.0 * 1024.0), 2) AS total_mb_transferred,
        COUNT(DISTINCT endpoint) AS unique_endpoints,
        COUNT(DISTINCT CASE WHEN status_code = 404 THEN endpoint END)
            AS unique_404_endpoints,
        COUNT(DISTINCT CASE WHEN status_code = 404 AND regexp_matches(
            lower(endpoint), '(^|/)(\\.env|\\.git|wp-admin|wp-login|phpmyadmin|admin|backup|config|server-status)(/|$)|/etc/passwd')
            THEN endpoint END) AS distinct_sensitive_404_paths,
        SUM(CASE WHEN status_code = 401 AND lower(endpoint) LIKE '%login%'
            THEN 1 ELSE 0 END) AS login_401,
        SUM(CASE WHEN regexp_matches(lower(endpoint),
            '(%27|''|union.{0,20}select|sleep\\s*\\(|drop\\s+table)')
            THEN 1 ELSE 0 END) AS sql_payload_markers,
        CAST(MIN(event_ts) AS VARCHAR) AS observed_start,
        CAST(MAX(event_ts) AS VARCHAR) AS observed_end,
        LIST(DISTINCT user_agent) AS user_agents,
        list_slice(LIST(DISTINCT endpoint), 1, 5) AS sample_endpoints
    FROM events
    GROUP BY src_ip
    ORDER BY total_requests DESC
    """


def _build_window_query(window_minutes: int) -> str:
    """Count events in an inclusive, timestamp-based trailing window per IP."""
    return f"""
    WITH rolling_counts AS (
        SELECT
            src_ip,
            COUNT(*) OVER (
                PARTITION BY src_ip
                ORDER BY event_ts
                RANGE BETWEEN INTERVAL '{window_minutes} minutes' PRECEDING
                    AND CURRENT ROW
            ) AS window_requests
        FROM events
    )
    SELECT
        src_ip,
        MAX(window_requests) AS max_requests_in_{window_minutes}min
    FROM rolling_counts
    GROUP BY src_ip
    ORDER BY max_requests_in_{window_minutes}min DESC
    """


def _rules_fired(
    rec: dict[str, Any],
    aggregate_rules: dict[str, dict[str, Any]],
    short_window_rule: dict[str, Any],
    window_minutes: int,
) -> list[str]:
    rules: list[str] = []
    metric_rules = (
        ("auth_failures_401", "auth_failures_401", ""),
        ("blocked_or_server_err", "blocked_or_server_err", ""),
        ("not_found_404", "not_found_404", ""),
        ("total_mb_transferred", "total_mb_transferred", " MB"),
    )
    for metric_name, rule_name, unit in metric_rules:
        rule = aggregate_rules[rule_name]
        if rule_name == "not_found_404" and rec.get("unique_404_endpoints", 0) < 5:
            continue
        if _op(rec.get(metric_name, 0), rule["operator"], rule["threshold"]):
            rules.append(f"{rule_name} {rule['operator']} {rule['threshold']}{unit}")

    window_key = f"max_requests_in_{window_minutes}min_window"
    window_rule = short_window_rule
    if window_key in rec and _op(
        rec[window_key], window_rule["operator"], window_rule["threshold"]
    ):
        rules.append(
            f"requests_per_{window_minutes}min_window "
            f"{window_rule['operator']} {window_rule['threshold']}"
        )
    return rules


def _build_detection_evidence(
    record: dict[str, Any],
    aggregate_rules: dict[str, dict[str, Any]],
    short_window_rule: dict[str, Any],
    window_minutes: int,
    catalog: dict[str, Any],
) -> list[dict[str, Any]]:
    mapping = {
        "auth_failures_401": ("excessive_401", "auth_failures_401"),
        "blocked_or_server_err": ("excessive_blocked", "blocked_or_server_err"),
        "not_found_404": ("excessive_404", "not_found_404"),
        "total_mb_transferred": ("high_transfer_volume", "total_mb_transferred"),
    }
    detections: list[dict[str, Any]] = []
    for metric, (rule_id, config_key) in mapping.items():
        rule = aggregate_rules[config_key]
        value = record[metric]
        if not _op(value, rule["operator"], rule["threshold"]):
            continue
        if rule_id == "excessive_404" and record["unique_404_endpoints"] < 5:
            continue
        detections.append(
            {
                "src_ip": record["src_ip"],
                "rule_id": rule_id,
                "detected_at": record["observed_end"],
                "window_start": record["observed_start"],
                "window_end": record["observed_end"],
                "window_minutes": None,
                "observed_value": value,
                "operator": rule["operator"],
                "threshold": rule["threshold"],
                "severity": "medium",
                "confidence": 0.65,
                "confidence_type": "deterministic_signal_strength",
                "facts": {
                    "login_endpoint_observed": record["login_401"] > 0,
                    "distinct_sensitive_paths": record["distinct_sensitive_404_paths"],
                    "sql_payload_markers": record["sql_payload_markers"],
                    "total_requests": record["total_requests"],
                    "unique_endpoints": record["unique_endpoints"],
                    "user_agents": record["user_agents"],
                },
                "mitre_mapping": None,
            }
        )
    window_rule = short_window_rule
    window_key = f"max_requests_in_{window_minutes}min_window"
    if _op(record[window_key], window_rule["operator"], window_rule["threshold"]):
        detections.append(
            {
                "src_ip": record["src_ip"],
                "rule_id": "request_burst",
                "detected_at": record["observed_end"],
                "window_start": None,
                "window_end": record["observed_end"],
                "window_minutes": window_minutes,
                "observed_value": record[window_key],
                "operator": window_rule["operator"],
                "threshold": window_rule["threshold"],
                "severity": "medium",
                "confidence": 0.65,
                "confidence_type": "deterministic_signal_strength",
                "facts": {"total_requests": record["total_requests"]},
                "mitre_mapping": None,
            }
        )
    indicator_rules = (
        (
            "sql_injection_payload",
            record["sql_payload_markers"] > 0,
            "sql_payload_markers",
        ),
        (
            "sensitive_404_scan",
            record["distinct_sensitive_404_paths"] >= 3
            and record["not_found_404"] >= 5,
            "distinct_sensitive_404_paths",
        ),
    )
    for rule_id, matched, observed_key in indicator_rules:
        if matched:
            evidence = {
                "src_ip": record["src_ip"],
                "rule_id": rule_id,
                "detected_at": record["observed_end"],
                "window_start": record["observed_start"],
                "window_end": record["observed_end"],
                "window_minutes": None,
                "observed_value": record[observed_key],
                "operator": ">=",
                "threshold": 3 if observed_key == "distinct_sensitive_404_paths" else 1,
                "severity": "high" if rule_id == "sql_injection_payload" else "medium",
                "confidence": 0.85,
                "confidence_type": "deterministic_signal_strength",
                "facts": {
                    "login_endpoint_observed": record["login_401"] > 0,
                    "distinct_sensitive_paths": record["distinct_sensitive_404_paths"],
                    "sql_payload_markers": record["sql_payload_markers"],
                    "supporting_endpoints": record["sample_endpoints"],
                },
            }
            evidence["mitre_mapping"] = map_evidence(evidence, catalog)
            detections.append(evidence)
    for evidence in detections:
        if (
            evidence["rule_id"] == "excessive_401"
            and evidence["facts"]["login_endpoint_observed"]
        ):
            evidence["mitre_mapping"] = map_evidence(evidence, catalog)
        if evidence["rule_id"] == "excessive_404":
            evidence["mitre_mapping"] = map_evidence(evidence, catalog)
    return detections


def _write_empty_output(output_path: Path) -> None:
    atomic_write_text(output_path, "[]\n")


def run_bigdata_aggregation(
    input_file: str | Path = DEFAULT_INPUT_FILE,
    output_file: str | Path = DEFAULT_OUTPUT_FILE,
    config_file: str | Path = DEFAULT_CONFIG_FILE,
) -> int:
    input_path, output_path = ensure_distinct_paths(
        input_file, output_file, operation="Aggregation"
    )
    config_path, output_path = ensure_distinct_paths(
        config_file, output_path, operation="Aggregation config and output"
    )
    config = _load_config(config_path)
    aggregate_rules = config["aggregate"]
    short_window_rule = config["short_window"]["requests_per_window"]
    window_minutes = config["short_window"]["window_minutes"]
    catalog = load_catalog()

    if not input_path.is_file():
        raise FileNotFoundError(
            f"Input file not found: {input_path}. Run generate_logs.py first."
        )
    output_path = prepare_output_path(output_path)

    # Treat a zero-byte or whitespace-only JSONL file as a valid empty dataset.
    with input_path.open("r", encoding="utf-8") as file:
        has_content = any(line.strip() for line in file)
    if not has_content:
        _write_empty_output(output_path)
        print(
            "[OK] Big Data analysis complete. Input file is empty; wrote [] profiles."
        )
        print(f"[OK] Aggregated profiles saved to {output_path}")
        return 0

    con = duckdb.connect(database=":memory:")
    try:
        # Pin naïve timestamps to UTC and normalize offset-bearing timestamps.
        con.execute("SET TimeZone = 'UTC'")
        try:
            con.execute(
                """
                CREATE TEMP TABLE events AS
                SELECT
                    TRY_CAST(timestamp AS TIMESTAMPTZ) AS event_ts,
                    TRY_CAST(src_ip AS VARCHAR) AS src_ip,
                    TRY_CAST(method AS VARCHAR) AS method,
                    TRY_CAST(endpoint AS VARCHAR) AS endpoint,
                    TRY_CAST(status_code AS INTEGER) AS status_code,
                    TRY_CAST(bytes_sent AS BIGINT) AS bytes_sent,
                    TRY_CAST(user_agent AS VARCHAR) AS user_agent
                FROM read_json_auto(?)
                """,
                [str(input_path)],
            )
        except duckdb.Error as exc:
            raise ValueError(
                f"Unable to read valid JSONL telemetry from {input_path}: {exc}"
            ) from exc

        validation = con.execute(
            """
            SELECT
                COUNT(*) AS event_count,
                COUNT(*) FILTER (
                    WHERE event_ts IS NULL
                       OR src_ip IS NULL OR trim(src_ip) = ''
                       OR method IS NULL OR trim(method) = ''
                       OR endpoint IS NULL OR trim(endpoint) = ''
                       OR status_code IS NULL OR status_code < 100 OR status_code > 599
                       OR bytes_sent IS NULL OR bytes_sent < 0
                       OR user_agent IS NULL OR trim(user_agent) = ''
                ) AS invalid_count
            FROM events
            """
        ).fetchone()
        event_count, invalid_count = validation
        if event_count == 0:
            _write_empty_output(output_path)
            print(
                "[OK] Big Data analysis complete. Input file contains no events; wrote []."
            )
            print(f"[OK] Aggregated profiles saved to {output_path}")
            return 0
        if invalid_count:
            raise ValueError(
                f"Invalid telemetry in {input_path}: {invalid_count} of "
                f"{event_count} event(s) have missing or invalid required fields."
            )

        aggregate_cursor = con.execute(_build_aggregate_query())
        aggregate_columns = [column[0] for column in aggregate_cursor.description]
        aggregate_records = [
            dict(zip(aggregate_columns, row)) for row in aggregate_cursor.fetchall()
        ]

        window_cursor = con.execute(_build_window_query(window_minutes))
        window_counts = {src_ip: count for src_ip, count in window_cursor.fetchall()}
    finally:
        con.close()

    window_key = f"max_requests_in_{window_minutes}min_window"
    suspicious_records: list[dict[str, Any]] = []
    for record in aggregate_records:
        record[window_key] = window_counts.get(record["src_ip"], 0)
        record["rules_fired"] = _rules_fired(
            record, aggregate_rules, short_window_rule, window_minutes
        )
        record["detections"] = _build_detection_evidence(
            record, aggregate_rules, short_window_rule, window_minutes, catalog
        )
        if not record["rules_fired"] and not record["detections"]:
            continue
        try:
            profile = AggregatedProfile(**record)
        except Exception as exc:
            raise ValueError(
                f"Invalid aggregated profile for {record.get('src_ip')}: {exc}"
            ) from exc
        suspicious_records.append(profile.model_dump())

    atomic_write_text(
        output_path, json.dumps(suspicious_records, indent=2, ensure_ascii=False) + "\n"
    )
    print(
        "[OK] Big Data analysis complete. "
        f"Isolated {len(suspicious_records)} suspicious IP profiles."
    )
    for record in suspicious_records:
        print(
            f" -> IP: {record['src_ip']:16} | Req: {record['total_requests']:4} | "
            f"401: {record['auth_failures_401']:3} | "
            f"403/500: {record['blocked_or_server_err']:3} | "
            f"404: {record['not_found_404']:3} | "
            f"Traffic: {record['total_mb_transferred']} MB | "
            f"Rules: {', '.join(record['rules_fired'])}"
        )
    print(f"[OK] Aggregated profiles saved to {output_path}")
    return len(suspicious_records)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="DuckDB OLAP log reduction and anomaly filtering"
    )
    parser.add_argument(
        "--input", default=str(DEFAULT_INPUT_FILE), help="Input JSONL file path"
    )
    parser.add_argument(
        "--output", default=str(DEFAULT_OUTPUT_FILE), help="Output JSON file path"
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_FILE),
        help="Threshold configuration JSON file path",
    )
    args = parser.parse_args()
    run_bigdata_aggregation(
        input_file=args.input,
        output_file=args.output,
        config_file=args.config,
    )


if __name__ == "__main__":
    main()
