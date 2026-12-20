import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ai_triage_agent import (
    MAX_DISCOVERED_MODELS,
    MODEL_DISCOVERY_PAGE_SIZE,
    GeminiErrorCategory,
    GeminiTriageError,
    _gemini_http_options,
    analyze_with_resilience,
    call_gemini_with_timeout,
    classify_gemini_error,
    get_prioritized_models,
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


def test_gemini_mock_retries_after_timeout(monkeypatch):
    monkeypatch.setattr("ai_triage_agent.time.sleep", lambda _: None)
    client = FakeClient(
        [TimeoutError("request timed out"), __import__("json").dumps(VALID)]
    )
    metrics = {}
    result = analyze_with_resilience(
        client, "prompt", ["fake-model"], max_attempts=2, retry_delay=0, metrics=metrics
    )
    assert result["severity"] == "HIGH"
    assert client.models.calls == 2
    assert metrics["errors_timeout"] == 1
    assert metrics["api_retries"] == 1


def test_pinned_sdk_http_timeout_bounds_real_local_request():
    from google import genai
    from google.genai import types

    request_received = threading.Event()
    handler_finished = threading.Event()

    class DelayedHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            request_received.set()
            try:
                time.sleep(1.0)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"candidates": []}')
            except OSError:
                pass
            finally:
                handler_finished.set()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), DelayedHandler)
    server.daemon_threads = True
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    client = genai.Client(
        api_key="local-test-key",
        http_options=types.HttpOptions(
            base_url=f"http://127.0.0.1:{server.server_port}",
            api_version="v1beta",
            retry_options=types.HttpRetryOptions(attempts=1),
        ),
    )
    started = time.perf_counter()
    try:
        with pytest.raises(Exception) as caught:
            call_gemini_with_timeout(client, "local-model", "prompt", timeout_sec=0.25)
        elapsed = time.perf_counter() - started
        assert classify_gemini_error(caught.value) == GeminiErrorCategory.TIMEOUT
        assert request_received.wait(1)
        assert elapsed < 0.8
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        assert handler_finished.wait(2)
        server_thread.join(timeout=2)
        assert not server_thread.is_alive()


def test_model_discovery_uses_bounded_sdk_transport_timeout():
    from google import genai

    request_received = threading.Event()
    handler_finished = threading.Event()

    class DelayedHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            request_received.set()
            try:
                time.sleep(1.0)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"models": [], "nextPageToken": "more"}')
            except OSError:
                pass
            finally:
                handler_finished.set()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), DelayedHandler)
    server.daemon_threads = True
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    options = _gemini_http_options(0.25).model_copy(
        update={
            "base_url": f"http://127.0.0.1:{server.server_port}",
            "api_version": "v1beta",
        }
    )
    client = genai.Client(api_key="local-test-key", http_options=options)
    metrics = {
        "api_failures": 0,
        **{f"errors_{category.value}": 0 for category in GeminiErrorCategory},
    }
    started = time.perf_counter()
    try:
        models = get_prioritized_models(client, metrics)
        elapsed = time.perf_counter() - started
        assert models == [
            "gemini-3.1-flash-lite",
            "gemini-3.5-flash",
            "gemini-3.8-flash",
        ]
        assert request_received.wait(1)
        assert elapsed < 0.8
        assert metrics["api_failures"] == 1
        assert metrics["errors_timeout"] == 1
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        assert handler_finished.wait(2)
        server_thread.join(timeout=2)
        assert not server_thread.is_alive()


def test_model_discovery_reads_only_first_page():
    accessed_names = []

    class Model:
        def __init__(self, name):
            self._name = name

        @property
        def name(self):
            accessed_names.append(self._name)
            return self._name

    class Pager:
        def __init__(self):
            self.page = [
                *[
                    Model(f"models/other-flash-{index}")
                    for index in range(MAX_DISCOVERED_MODELS - 3)
                ],
                Model("models/gemini-3.1-flash-lite"),
                Model("models/gemini-3.5-flash"),
                Model("models/gemini-3.8-flash"),
                *[Model(f"models/overflow-flash-{index}") for index in range(50)],
            ]

        def __iter__(self):
            raise AssertionError("discovery must not iterate through pager pages")

    class Models:
        calls = 0
        config = None

        def list(self, *, config):
            self.calls += 1
            self.config = config
            return Pager()

    models_api = Models()
    discovered = get_prioritized_models(SimpleNamespace(models=models_api))
    assert discovered == [
        "gemini-3.1-flash-lite",
        "gemini-3.5-flash",
        "gemini-3.8-flash",
    ]
    assert len(accessed_names) == MAX_DISCOVERED_MODELS
    assert models_api.calls == 1
    assert models_api.config == {"page_size": MODEL_DISCOVERY_PAGE_SIZE}
    assert len(discovered) <= MAX_DISCOVERED_MODELS


def test_model_discovery_timeout_falls_back_and_counts_failure():
    class Models:
        def list(self, *, config):
            raise TimeoutError("discovery timed out")

    metrics = {
        "api_failures": 0,
        **{f"errors_{category.value}": 0 for category in GeminiErrorCategory},
    }
    models = get_prioritized_models(SimpleNamespace(models=Models()), metrics)
    assert models == [
        "gemini-3.1-flash-lite",
        "gemini-3.5-flash",
        "gemini-3.8-flash",
    ]
    assert metrics["api_failures"] == 1
    assert metrics["errors_timeout"] == 1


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
