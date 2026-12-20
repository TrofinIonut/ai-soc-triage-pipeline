import argparse
import json
import math
import os
import time
from enum import StrEnum
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, ConfigDict, Field

from output_paths import (
    DEFAULT_OUTPUT_DIR,
    atomic_write_text,
    ensure_distinct_paths,
    prepare_output_path,
    resolve_path,
)

load_dotenv()

DEFAULT_INPUT_FILE = DEFAULT_OUTPUT_DIR / "suspicious_profiles.json"
DEFAULT_OUTPUT_FILE = DEFAULT_OUTPUT_DIR / "triage_report.json"
MODEL_DISCOVERY_PAGE_SIZE = 100
MAX_DISCOVERED_MODELS = 100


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
    if isinstance(error, TimeoutError):
        return GeminiErrorCategory.TIMEOUT
    if "timeout" in error_name:
        return GeminiErrorCategory.TIMEOUT
    cause = error.__cause__ or error.__context__
    if cause is not None and cause is not error:
        cause_category = classify_gemini_error(cause)
        if cause_category == GeminiErrorCategory.TIMEOUT:
            return cause_category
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


def get_prioritized_models(
    client: genai.Client, metrics: dict | None = None
) -> list[str]:
    preferred_order = ["gemini-3.1-flash-lite", "gemini-3.5-flash", "gemini-3.8-flash"]
    available = []
    try:
        # In google-genai 3.6.1, list() fetches the first page eagerly and the
        # Pager fetches another page only when iterated past the current page.
        # Read .page directly so discovery performs at most one HTTP request.
        pager = client.models.list(config={"page_size": MODEL_DISCOVERY_PAGE_SIZE})
        for m in pager.page[:MAX_DISCOVERED_MODELS]:
            name = m.name.replace("models/", "")
            if (
                "flash" in name
                and "2.5" not in name
                and "tts" not in name
                and "image" not in name
            ):
                available.append(name)
    except Exception as exc:  # noqa: BLE001 - model discovery is best-effort.
        if metrics is not None:
            category = classify_gemini_error(exc)
            metrics["api_failures"] += 1
            metrics[f"errors_{category.value}"] += 1
        print(
            "[WARN] Gemini model discovery failed; using preferred models",
            flush=True,
        )
        return preferred_order

    ordered = [m for m in preferred_order if m in available]
    for m in available:
        if m not in ordered:
            ordered.append(m)
    return ordered[:3] if ordered else preferred_order


def _gemini_http_options(timeout_sec: float) -> types.HttpOptions:
    return types.HttpOptions(
        timeout=timeout_sec * 1000,
        retry_options=types.HttpRetryOptions(attempts=1),
    )


def _create_gemini_client(api_key: str, timeout_sec: float) -> genai.Client:
    return genai.Client(
        api_key=api_key,
        http_options=_gemini_http_options(timeout_sec),
    )


def call_gemini_with_timeout(
    client: genai.Client, model_name: str, prompt: str, timeout_sec: int = 25
) -> dict:
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        raise ValueError("Gemini request timeout must be finite and positive")
    response = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=0.1,
            response_mime_type="application/json",
            response_schema=ThreatAssessment,
            http_options=_gemini_http_options(timeout_sec),
        ),
    )
    if not response or not isinstance(response.text, str) or not response.text.strip():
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


def analyze_with_resilience(
    client: genai.Client,
    prompt: str,
    models: list[str],
    *,
    max_attempts: int = 2,
    retry_delay: float = 1.0,
    timeout_sec: int = 25,
    metrics: dict | None = None,
) -> dict:
    if max_attempts < 1:
        raise ValueError("max_attempts must be at least one")
    if not math.isfinite(retry_delay) or retry_delay < 0:
        raise ValueError("retry_delay must be finite and non-negative")
    if not math.isfinite(timeout_sec) or timeout_sec <= 0:
        raise ValueError("timeout_sec must be finite and positive")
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
                    client, model_name, prompt, timeout_sec=timeout_sec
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
    request_timeout: int = 25,
    max_attempts: int = 2,
    retry_delay: float = 1.0,
    profile_delay: float = 6.0,
) -> None:
    if not math.isfinite(request_timeout) or request_timeout <= 0:
        raise ValueError("--request-timeout must be finite and positive")
    if max_attempts < 1:
        raise ValueError("--max-attempts must be at least one")
    if not math.isfinite(retry_delay) or retry_delay < 0:
        raise ValueError("--retry-delay must be finite and non-negative")
    if not math.isfinite(profile_delay) or profile_delay < 0:
        raise ValueError("--profile-delay must be finite and non-negative")
    stage_started = time.perf_counter()
    input_path, resolved_output = ensure_distinct_paths(
        input_file, output_file, operation="AI triage"
    )
    output_path = prepare_output_path(resolved_output)
    metrics_path = resolve_path(output_path.with_name("triage_metrics.json"))
    if metrics_path == input_path or metrics_path == output_path:
        raise ValueError(
            f"AI triage report and metrics paths conflict with each other or input: "
            f"{input_path}, {output_path}, {metrics_path}"
        )
    if not input_path.is_file():
        raise FileNotFoundError(
            f"Missing {input_path}. Run bigdata_aggregator.py first."
        )

    with input_path.open("r", encoding="utf-8") as f:
        suspicious_profiles = json.load(f)
    if not isinstance(suspicious_profiles, list):
        raise TypeError(f"Expected a JSON list of suspicious profiles in {input_path}")

    if not suspicious_profiles:
        atomic_write_text(output_path, "[]\n")
        metrics_path = prepare_output_path(metrics_path)
        empty_metrics = {
            "api_failures": 0,
            "api_retries": 0,
            "retry_attempts": 0,
            **{f"errors_{category.value}": 0 for category in GeminiErrorCategory},
        }
        atomic_write_text(
            metrics_path,
            json.dumps(
                {
                    **empty_metrics,
                    "alerts_triaged": 0,
                    "request_durations_seconds": [],
                    "total_duration_seconds": round(
                        time.perf_counter() - stage_started, 6
                    ),
                },
                indent=2,
            )
            + "\n",
        )
        print(f"[OK] No suspicious profiles; wrote an empty report to {output_path}")
        return

    api_metrics = {
        "api_failures": 0,
        "api_retries": 0,
        "retry_attempts": 0,
        **{f"errors_{category.value}": 0 for category in GeminiErrorCategory},
    }
    api_key = os.getenv("GEMINI_API_KEY")
    client = _create_gemini_client(api_key, request_timeout) if api_key else None
    models = get_prioritized_models(client, api_metrics) if client else []
    final_reports = []
    total = len(suspicious_profiles)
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
        failure_already_counted = client is None
        try:
            if client is None:
                api_metrics["api_failures"] += 1
                api_metrics["errors_authentication"] += 1
                raise GeminiTriageError(
                    GeminiErrorCategory.AUTHENTICATION,
                    "GEMINI_API_KEY unavailable; deterministic alert retained",
                )
            # The resilience wrapper records request failures and exhausted retries.
            failure_already_counted = True
            assessment = analyze_with_resilience(
                client,
                prompt,
                models,
                max_attempts=max_attempts,
                retry_delay=retry_delay,
                timeout_sec=request_timeout,
                metrics=api_metrics,
            )
            # Resilience metrics count API/schema failures raised inside the
            # request path. Post-response evidence checks below are accounted here.
            failure_already_counted = False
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
            if not failure_already_counted:
                api_metrics["api_failures"] += 1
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

        if idx < len(suspicious_profiles) and profile_delay:
            time.sleep(profile_delay)

    atomic_write_text(
        output_path,
        json.dumps(final_reports, indent=2, ensure_ascii=False) + "\n",
    )
    metrics_path = prepare_output_path(metrics_path)
    atomic_write_text(
        metrics_path,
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
    parser.add_argument(
        "--request-timeout",
        type=int,
        default=25,
        help="Gemini HTTP request timeout in seconds (default: 25)",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=2,
        help="Maximum application attempts per model (default: 2)",
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=1.0,
        help="Delay in seconds between retry rounds (default: 1)",
    )
    parser.add_argument(
        "--profile-delay",
        type=float,
        default=6.0,
        help="Delay in seconds between profiles (default: 6)",
    )
    args = parser.parse_args()
    run_ai_triage(
        args.input,
        args.output,
        request_timeout=args.request_timeout,
        max_attempts=args.max_attempts,
        retry_delay=args.retry_delay,
        profile_delay=args.profile_delay,
    )
