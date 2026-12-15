import argparse
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from enum import StrEnum
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, ConfigDict, Field

from output_paths import prepare_output_path

load_dotenv()

DEFAULT_INPUT_FILE = Path("output") / "suspicious_profiles.json"
DEFAULT_OUTPUT_FILE = Path("output") / "triage_report.json"


class GeminiErrorCategory(StrEnum):
    AUTHENTICATION = "authentication"
    INVALID_REQUEST = "invalid_request"
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    NETWORK = "network"
    MALFORMED_RESPONSE = "malformed_response"
    API_ERROR = "api_error"
    RETRIES_EXHAUSTED = "retries_exhausted"


class GeminiTriageError(RuntimeError):
    def __init__(self, category: GeminiErrorCategory, message: str):
        super().__init__(message)
        self.category = category


def classify_gemini_error(error: Exception) -> GeminiErrorCategory:
    status = getattr(error, "status_code", getattr(error, "code", None))
    try:
        status = int(status)
    except (TypeError, ValueError):
        pass
    error_name = type(error).__name__.lower()
    if status in (401, 403):
        return GeminiErrorCategory.AUTHENTICATION
    if status in (400, 404, 422):
        return GeminiErrorCategory.INVALID_REQUEST
    if status == 429:
        return GeminiErrorCategory.RATE_LIMIT
    if isinstance(error, (TimeoutError, FuturesTimeoutError)):
        return GeminiErrorCategory.TIMEOUT
    if "timeout" in error_name:
        return GeminiErrorCategory.TIMEOUT
    if isinstance(error, (ConnectionError, OSError)) or any(
        marker in error_name for marker in ("connect", "network", "transport")
    ):
        return GeminiErrorCategory.NETWORK
    if isinstance(error, (ValueError, json.JSONDecodeError)):
        return GeminiErrorCategory.MALFORMED_RESPONSE
    return GeminiErrorCategory.API_ERROR


class ThreatAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    attack_classification: str = Field(min_length=2, max_length=120)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence_score: int = Field(ge=0, le=100)
    technical_summary: str = Field(min_length=10, max_length=1200)
    evidence_refs: list[str] = Field(max_length=20)
    mitre_attack_technique: str | None
    recommended_remediation: list[str] = Field(min_length=1, max_length=6)
    uncertainty: str = Field(min_length=3, max_length=500)
    missing_information: list[str] = Field(max_length=10)


SYSTEM_PROMPT = """
You are a Senior SOC Threat Analyst performing automated Tier-1/Tier-2 alert triage.
You receive aggregated network and HTTP telemetry metrics for suspicious source IPs extracted from a Big Data log pipeline.
Analyze the request rate, HTTP status code distribution, user agents, and sampled endpoints objectively.
Map the behavior accurately to the MITRE ATT&CK framework and provide actionable containment steps.
Do not invent telemetry data or evidence references. Do not select ATT&CK techniques;
use only the supplied deterministic mapping, or leave it unmapped.
"""


def get_prioritized_models(client: genai.Client) -> list[str]:
    preferred_order = ["gemini-3.1-flash-lite", "gemini-3.5-flash", "gemini-3.8-flash"]
    available = []
    try:
        for m in client.models.list():
            name = m.name.replace("models/", "")
            if (
                "flash" in name
                and "2.5" not in name
                and "tts" not in name
                and "image" not in name
            ):
                available.append(name)
    except Exception:  # noqa: BLE001 - model discovery is best-effort.
        return preferred_order

    ordered = [m for m in preferred_order if m in available]
    for m in available:
        if m not in ordered:
            ordered.append(m)
    return ordered[:3] if ordered else preferred_order


def call_gemini_with_timeout(
    client: genai.Client, model_name: str, prompt: str, timeout_sec: int = 25
) -> dict:
    def _api_call():
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                temperature=0.1,
                response_mime_type="application/json",
                response_schema=ThreatAssessment,
            ),
        )
        if (
            not response
            or not isinstance(response.text, str)
            or not response.text.strip()
        ):
            raise GeminiTriageError(
                GeminiErrorCategory.MALFORMED_RESPONSE,
                "Gemini returned an empty response",
            )
        try:
            data = json.loads(response.text)
        except json.JSONDecodeError as exc:
            raise GeminiTriageError(
                GeminiErrorCategory.MALFORMED_RESPONSE, "Gemini returned malformed JSON"
            ) from exc
        try:
            assessment = ThreatAssessment.model_validate(data)
        except Exception as exc:
            raise GeminiTriageError(
                GeminiErrorCategory.MALFORMED_RESPONSE,
                "Gemini response failed schema validation",
            ) from exc
        return assessment.model_dump()

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_api_call)
    try:
        return future.result(timeout=timeout_sec)
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def analyze_with_resilience(
    client: genai.Client,
    prompt: str,
    models: list[str],
    *,
    max_attempts: int = 2,
    retry_delay: float = 1.0,
    metrics: dict | None = None,
) -> dict:
    metrics = metrics if metrics is not None else {}
    categories = [category.value for category in GeminiErrorCategory]
    metrics.setdefault("api_failures", 0)
    metrics.setdefault("api_retries", 0)
    metrics.setdefault("retry_attempts", 0)
    for category in categories:
        metrics.setdefault(f"errors_{category}", 0)
    last_error = None
    for attempt in range(max_attempts):
        for model_name in models:
            try:
                print(f"  -> Folosesc modelul {model_name}...", flush=True)
                return call_gemini_with_timeout(
                    client, model_name, prompt, timeout_sec=25
                )
            except Exception as exc:
                category = (
                    exc.category
                    if isinstance(exc, GeminiTriageError)
                    else classify_gemini_error(exc)
                )
                last_error = exc
                metrics["api_failures"] += 1
                metrics[f"errors_{category.value}"] += 1
                retryable = category in {
                    GeminiErrorCategory.RATE_LIMIT,
                    GeminiErrorCategory.TIMEOUT,
                    GeminiErrorCategory.NETWORK,
                    GeminiErrorCategory.MALFORMED_RESPONSE,
                } or getattr(exc, "status_code", None) in (500, 502, 503, 504)
                if not retryable:
                    raise GeminiTriageError(
                        category,
                        "Gemini request rejected; deterministic alert retained",
                    ) from exc
                print(
                    f"[WARN] Gemini {category.value}; trying next model/attempt",
                    flush=True,
                )
                metrics["retry_attempts"] += 1

        if attempt + 1 < max_attempts:
            metrics["api_retries"] += 1
            print(
                f"  [INFO] Retrying transient Gemini failure after {retry_delay}s",
                flush=True,
            )
            time.sleep(retry_delay)

    metrics["errors_retries_exhausted"] += 1
    raise GeminiTriageError(
        GeminiErrorCategory.RETRIES_EXHAUSTED,
        "Gemini retries exhausted; deterministic alert retained",
    ) from last_error


def _merge_duplicate_profiles(suspicious_profiles: list[dict]) -> list[dict]:
    """Group by source IP while preserving every distinct evidence observation."""
    grouped = {}
    for profile in suspicious_profiles:
        ip = profile["src_ip"]
        if ip not in grouped:
            grouped[ip] = profile
            continue
        existing = grouped[ip]
        merged_detections = existing.get("detections", []) + profile.get(
            "detections", []
        )
        by_evidence = {}
        for item in merged_detections:
            key = json.dumps(item, sort_keys=True, separators=(",", ":"))
            by_evidence[key] = item
        existing["detections"] = list(by_evidence.values())
        existing["rules_fired"] = sorted(
            set(existing.get("rules_fired", [])) | set(profile.get("rules_fired", []))
        )
    return list(grouped.values())


def run_ai_triage(
    input_file: str | Path = DEFAULT_INPUT_FILE,
    output_file: str | Path = DEFAULT_OUTPUT_FILE,
) -> None:
    stage_started = time.perf_counter()
    output_path = prepare_output_path(output_file)
    input_path = Path(input_file)
    if not input_path.is_file():
        raise FileNotFoundError(
            f"Missing {input_path}. Run bigdata_aggregator.py first."
        )

    with input_path.open("r", encoding="utf-8") as f:
        suspicious_profiles = json.load(f)
    if not isinstance(suspicious_profiles, list):
        raise TypeError(f"Expected a JSON list of suspicious profiles in {input_path}")

    if not suspicious_profiles:
        output_path.write_text("[]\n", encoding="utf-8")
        metrics_path = prepare_output_path(output_path.with_name("triage_metrics.json"))
        metrics_path.write_text(
            json.dumps(
                {
                    "alerts_triaged": 0,
                    "api_failures": 0,
                    "api_retries": 0,
                    "total_duration_seconds": round(
                        time.perf_counter() - stage_started, 6
                    ),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"[OK] No suspicious profiles; wrote an empty report to {output_path}")
        return

    api_key = os.getenv("GEMINI_API_KEY")
    client = genai.Client(api_key=api_key) if api_key else None
    models = get_prioritized_models(client) if client else []
    final_reports = []
    total = len(suspicious_profiles)
    api_metrics = {
        "api_failures": 0,
        "api_retries": 0,
        "retry_attempts": 0,
        **{f"errors_{category.value}": 0 for category in GeminiErrorCategory},
    }
    request_durations = []

    print(f"[INFO] Ordine modele: {models}")
    print(
        f"[INFO] Trimit {total} profiluri suspecte catre AI pentru analiza...\n",
        flush=True,
    )

    # Defensive grouping: merge duplicate IP profiles without dropping evidence.
    suspicious_profiles = _merge_duplicate_profiles(suspicious_profiles)

    def priority(profile):
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        detections = profile.get("detections", [])
        severity = max(
            (rank.get(item.get("severity", "low").lower(), 1) for item in detections),
            default=0,
        )
        confidence = max((item.get("confidence", 0) for item in detections), default=0)
        return severity, confidence, profile.get("total_requests", 0), profile["src_ip"]

    def analyst_actions(profile):
        rules = {item.get("rule_id") for item in profile.get("detections", [])}
        actions = []
        if "excessive_401" in rules:
            actions.extend(
                [
                    "Review authentication outcomes and affected accounts.",
                    "Check for successful logins after the observed failures.",
                ]
            )
        if "sql_injection_payload" in rules:
            actions.extend(
                [
                    "Inspect application and database logs for successful query execution.",
                    "Review WAF coverage for the observed payload patterns.",
                ]
            )
        if "sensitive_404_scan" in rules:
            actions.append(
                "Confirm whether the source is an authorized scanner before blocking it."
            )
        if "high_transfer_volume" in rules:
            actions.append(
                "Validate response destinations and data sensitivity; byte volume alone does not identify exfiltration."
            )
        if "request_burst" in rules:
            actions.append(
                "Correlate the burst with service health and known client jobs before applying rate limits."
            )
        return actions or [
            "Review the deterministic rule evidence and correlate with application logs."
        ]

    # Stage 2 groups by source IP; this stable sort prioritizes deterministic severity.
    suspicious_profiles.sort(key=priority, reverse=True)
    for idx, profile in enumerate(suspicious_profiles, start=1):
        ip = profile["src_ip"]
        print(f"[{idx}/{total}] Analizez IP-ul {ip}...", flush=True)

        prompt = (
            "Interpret this deterministic SOC alert. Do not invent evidence or "
            "ATT&CK mappings. evidence_refs must only use provided rule_id values. "
            "mitre_attack_technique must be null; preserve the deterministic mapping "
            "outside your interpretation. State uncertainty and missing telemetry.\n"
            f"{json.dumps(profile, indent=2)}"
        )
        request_started = time.perf_counter()
        triage_error = None
        error_already_counted = client is None
        try:
            if client is None:
                api_metrics["api_failures"] += 1
                api_metrics["errors_authentication"] += 1
                raise GeminiTriageError(
                    GeminiErrorCategory.AUTHENTICATION,
                    "GEMINI_API_KEY unavailable; deterministic alert retained",
                )
            # The resilience wrapper records request failures and exhausted retries.
            error_already_counted = True
            assessment = analyze_with_resilience(
                client, prompt, models, metrics=api_metrics
            )
            allowed_refs = {item["rule_id"] for item in profile.get("detections", [])}
            if set(assessment["evidence_refs"]) - allowed_refs:
                raise GeminiTriageError(
                    GeminiErrorCategory.MALFORMED_RESPONSE,
                    "Unsupported evidence reference",
                )
            allowed_mitre = {
                item["mitre_mapping"]["technique_id"]
                for item in profile.get("detections", [])
                if item.get("mitre_mapping")
            }
            if assessment["mitre_attack_technique"] not in (None, *allowed_mitre):
                raise GeminiTriageError(
                    GeminiErrorCategory.MALFORMED_RESPONSE, "Unsupported ATT&CK mapping"
                )
        except GeminiTriageError as exc:
            triage_error = exc.category.value
            assessment = None
            if not error_already_counted:
                api_metrics[f"errors_{exc.category.value}"] = (
                    api_metrics.get(f"errors_{exc.category.value}", 0) + 1
                )
        request_durations.append(time.perf_counter() - request_started)

        report_entry = {
            "source_ip": ip,
            "deterministic_findings": profile.get("detections", []),
            "ai_interpretation": assessment,
            "triage_error": triage_error,
            "deterministic_severity": max(
                (item["severity"] for item in profile.get("detections", [])),
                default="low",
            ),
            "deterministic_confidence": max(
                (item["confidence"] for item in profile.get("detections", [])),
                default=0,
            ),
            "analyst_recommendations": analyst_actions(profile),
            "telemetry_summary": {
                "total_requests": profile["total_requests"],
                "requests_per_minute": profile["requests_per_minute"],
                "total_mb_transferred": profile["total_mb_transferred"],
                "user_agents": profile["user_agents"],
            },
            "ai_triage": assessment,
        }
        final_reports.append(report_entry)

        print(f"=== IP: {ip} ===")
        if assessment:
            print(
                f"  Atac AI: {assessment['attack_classification']} ({assessment['severity']})"
            )
            print(f"  Incredere LLM: {assessment['confidence_score']}%")
        else:
            print(
                f"  Gemini unavailable ({triage_error}); deterministic alert retained."
            )

        if idx < total:
            time.sleep(6)

    output_path.write_text(
        json.dumps(final_reports, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    metrics_path = prepare_output_path(output_path.with_name("triage_metrics.json"))
    metrics_path.write_text(
        json.dumps(
            {
                **api_metrics,
                "alerts_triaged": len(final_reports),
                "request_durations_seconds": [round(x, 6) for x in request_durations],
                "total_duration_seconds": round(time.perf_counter() - stage_started, 6),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print(f"[OK] Raportul complet SOC a fost salvat in {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Gemini-assisted SOC alert triage")
    parser.add_argument(
        "--input",
        default=str(DEFAULT_INPUT_FILE),
        help="Suspicious profiles JSON produced by Stage 2",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_FILE),
        help="Output triage report JSON path",
    )
    args = parser.parse_args()
    run_ai_triage(args.input, args.output)
