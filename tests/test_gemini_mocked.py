import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai_triage_agent import (
    GeminiErrorCategory,
    GeminiTriageError,
    analyze_with_resilience,
    call_gemini_with_timeout,
    classify_gemini_error,
)

VALID = {
    "attack_classification": "Credential guessing",
    "severity": "HIGH",
    "confidence_score": 80,
    "technical_summary": "Repeated failed logins were observed.",
    "evidence_refs": ["excessive_401"],
    "mitre_attack_technique": None,
    "recommended_remediation": ["Review authentication logs."],
    "uncertainty": "Successful authentication is not established.",
    "missing_information": ["Account outcome"],
}


class FakeModels:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = 0

    def generate_content(self, **kwargs):
        self.calls += 1
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return SimpleNamespace(text=response)


class FakeClient:
    def __init__(self, responses):
        self.models = FakeModels(responses)


def test_gemini_mock_success_is_schema_validated():
    client = FakeClient([__import__("json").dumps(VALID)])
    result = call_gemini_with_timeout(client, "fake-model", "prompt", 2)
    assert result["severity"] == "HIGH"
    assert result["mitre_attack_technique"] is None


@pytest.mark.parametrize("text", ["", "not-json", '{"severity":"HIGH"}'])
def test_gemini_mock_rejects_empty_malformed_and_missing_fields(text):
    with pytest.raises(GeminiTriageError) as caught:
        call_gemini_with_timeout(FakeClient([text]), "fake-model", "prompt", 2)
    assert caught.value.category == GeminiErrorCategory.MALFORMED_RESPONSE


def test_gemini_mock_retries_rate_limit(monkeypatch):
    class RateLimitError(Exception):
        status_code = 429

    monkeypatch.setattr("ai_triage_agent.time.sleep", lambda _: None)
    client = FakeClient([RateLimitError("limited"), __import__("json").dumps(VALID)])
    metrics = {}
    result = analyze_with_resilience(
        client, "prompt", ["fake-model"], max_attempts=2, retry_delay=0, metrics=metrics
    )
    assert result["severity"] == "HIGH"
    assert metrics["api_failures"] == 1
    assert metrics["api_retries"] == metrics["retry_attempts"] == 1
    assert metrics["errors_rate_limit"] == 1


def test_gemini_mock_timeout_fails_after_bounded_attempts(monkeypatch):
    from concurrent.futures import TimeoutError

    monkeypatch.setattr("ai_triage_agent.time.sleep", lambda _: None)
    metrics = {}
    with pytest.raises(GeminiTriageError, match="retries exhausted"):
        analyze_with_resilience(
            FakeClient([TimeoutError(), TimeoutError()]),
            "prompt",
            ["m"],
            max_attempts=2,
            retry_delay=0,
            metrics=metrics,
        )
    assert metrics["api_failures"] == 2
    assert metrics["api_retries"] == 1
    assert metrics["errors_timeout"] == 2
    assert metrics["errors_retries_exhausted"] == 1


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (
            type("E", (Exception,), {"status_code": 401})(),
            GeminiErrorCategory.AUTHENTICATION,
        ),
        (
            type("E", (Exception,), {"status_code": 400})(),
            GeminiErrorCategory.INVALID_REQUEST,
        ),
        (
            type("E", (Exception,), {"status_code": 429})(),
            GeminiErrorCategory.RATE_LIMIT,
        ),
        (TimeoutError(), GeminiErrorCategory.TIMEOUT),
        (ConnectionError(), GeminiErrorCategory.NETWORK),
        (ValueError("malformed"), GeminiErrorCategory.MALFORMED_RESPONSE),
        (RuntimeError("provider"), GeminiErrorCategory.API_ERROR),
    ],
)
def test_error_categories_are_explicit(error, category):
    assert classify_gemini_error(error) == category


def test_authentication_error_is_not_retried():
    class AuthError(Exception):
        status_code = 401

    metrics = {}
    with pytest.raises(GeminiTriageError) as caught:
        analyze_with_resilience(
            FakeClient([AuthError("unauthorized")]),
            "prompt",
            ["m"],
            max_attempts=3,
            retry_delay=0,
            metrics=metrics,
        )
    assert caught.value.category == GeminiErrorCategory.AUTHENTICATION
    assert metrics["errors_authentication"] == 1
    assert metrics["retry_attempts"] == 0


def test_invalid_request_error_is_classified_and_not_retried():
    class RequestError(Exception):
        status_code = 400

    metrics = {}
    with pytest.raises(GeminiTriageError) as caught:
        analyze_with_resilience(
            FakeClient([RequestError("bad request")]),
            "prompt",
            ["m"],
            max_attempts=3,
            retry_delay=0,
            metrics=metrics,
        )
    assert caught.value.category == GeminiErrorCategory.INVALID_REQUEST
    assert metrics["retry_attempts"] == 0


def test_network_error_retries_and_exhaustion_is_counted(monkeypatch):
    monkeypatch.setattr("ai_triage_agent.time.sleep", lambda _: None)
    metrics = {}
    with pytest.raises(GeminiTriageError) as caught:
        analyze_with_resilience(
            FakeClient([ConnectionError("offline"), ConnectionError("offline")]),
            "prompt",
            ["m"],
            max_attempts=2,
            retry_delay=0,
            metrics=metrics,
        )
    assert caught.value.category == GeminiErrorCategory.RETRIES_EXHAUSTED
    assert metrics["errors_network"] == 2
    assert metrics["errors_retries_exhausted"] == 1
