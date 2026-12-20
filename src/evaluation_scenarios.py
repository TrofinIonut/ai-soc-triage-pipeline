"""Deterministic, labeled inputs for scenario-based detector evaluation.

Labels describe the authored scenario behavior and are never passed to the
detection engine. IP addresses are reused between scenarios intentionally; the
evaluation unit is therefore (scenario_id, source_ip).
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from generate_logs import DEFAULT_SEED, generate_dataset
from output_paths import atomic_text_writer

Label = Literal["benign", "malicious"]
START = datetime(2026, 1, 1, tzinfo=UTC)
COMMON_ENDPOINTS = ["/", "/api/profile", "/api/products", "/api/orders"]


@dataclass(frozen=True)
class ScenarioDefinition:
    scenario_id: str
    description: str
    seed: int | None
    kind: str


@dataclass(frozen=True)
class ScenarioInput:
    definition: ScenarioDefinition
    events: list[dict]
    labels: dict[str, Label]


SCENARIOS = (
    ScenarioDefinition(
        "baseline",
        "Original 50,000-event mixed synthetic baseline with its existing labels and configuration.",
        DEFAULT_SEED,
        "legacy_baseline",
    ),
    ScenarioDefinition(
        "baseline_benign",
        "Ordinary successful browsing traffic from several clients.",
        101,
        "baseline_benign",
    ),
    ScenarioDefinition(
        "benign_auth_lookalikes",
        "Benign login mistakes at and just above the aggregate 401 threshold.",
        102,
        "benign_auth_lookalikes",
    ),
    ScenarioDefinition(
        "benign_404_lookalikes",
        "Ordinary missing pages, including diverse 404 activity near the aggregate rule.",
        103,
        "benign_404_lookalikes",
    ),
    ScenarioDefinition(
        "benign_burst_transfer",
        "Legitimate short bursts and large downloads that resemble rate or volume alerts.",
        104,
        "benign_burst_transfer",
    ),
    ScenarioDefinition(
        "obvious_attacks",
        "Clear brute force, SQL injection, sensitive-path scan, and bulk-transfer behaviors.",
        105,
        "obvious_attacks",
    ),
    ScenarioDefinition(
        "low_and_slow_attacks",
        "Sparse credential attempts and a low-frequency scan expected to evade current rules.",
        106,
        "low_and_slow_attacks",
    ),
)


def _event(
    src_ip: str,
    minute: int,
    second: int = 0,
    *,
    endpoint: str = "/api/profile",
    status_code: int = 200,
    bytes_sent: int = 2_000,
    method: str = "GET",
    user_agent: str = "Mozilla/5.0 scenario-client",
) -> dict:
    return {
        "timestamp": (START + timedelta(minutes=minute, seconds=second)).isoformat(),
        "src_ip": src_ip,
        "method": method,
        "endpoint": endpoint,
        "status_code": status_code,
        "bytes_sent": bytes_sent,
        "user_agent": user_agent,
    }


def _build_events(kind: str, seed: int) -> tuple[list[dict], dict[str, Label]]:
    rng = random.Random(seed)
    events: list[dict] = []
    labels: dict[str, Label] = {}

    def label(src_ip: str, value: Label) -> None:
        if src_ip in labels:
            raise ValueError(f"Duplicate ground-truth label for {src_ip} in {kind}")
        labels[src_ip] = value

    def ordinary_client(src_ip: str, count: int, spread_minutes: int = 120) -> None:
        label(src_ip, "benign")
        for index in range(count):
            minute = (index * 37 + rng.randrange(spread_minutes)) % spread_minutes
            endpoint = rng.choice(COMMON_ENDPOINTS)
            events.append(_event(src_ip, minute, endpoint=endpoint))

    if kind == "legacy_baseline":
        raise ValueError(
            "The legacy baseline must use the original generator and labels"
        )
    if kind == "baseline_benign":
        for src_ip in ("192.0.2.10", "192.0.2.11", "192.0.2.12"):
            ordinary_client(src_ip, 60)
    elif kind == "benign_auth_lookalikes":
        for src_ip, attempts in (("192.0.2.10", 20), ("192.0.2.11", 21)):
            label(src_ip, "benign")
            events.extend(
                _event(
                    src_ip,
                    index * 6,
                    endpoint="/api/login",
                    method="POST",
                    status_code=401,
                    bytes_sent=280,
                    user_agent="Mozilla/5.0 scenario-client",
                )
                for index in range(attempts)
            )
        ordinary_client("192.0.2.12", 5)
    elif kind == "benign_404_lookalikes":
        repeated_ip = "192.0.2.10"
        label(repeated_ip, "benign")
        events.extend(
            _event(
                repeated_ip,
                index,
                endpoint="/products/retired-item",
                status_code=404,
            )
            for index in range(31)
        )
        diverse_ip = "192.0.2.11"
        label(diverse_ip, "benign")
        events.extend(
            _event(
                diverse_ip,
                index // 6,
                second=(index % 6) * 10,
                endpoint=f"/products/missing-{index}",
                status_code=404,
            )
            for index in range(36)
        )
        ordinary_client("192.0.2.12", 5)
    elif kind == "benign_burst_transfer":
        burst_ip = "192.0.2.10"
        label(burst_ip, "benign")
        events.extend(
            _event(
                burst_ip,
                10,
                second=index * 2,
                endpoint=rng.choice(COMMON_ENDPOINTS),
            )
            for index in range(101)
        )
        download_ip = "192.0.2.11"
        label(download_ip, "benign")
        events.append(
            _event(
                download_ip,
                20,
                endpoint="/downloads/customer-export.csv",
                bytes_sent=70_000_000,
            )
        )
        ordinary_client("192.0.2.12", 5)
    elif kind == "obvious_attacks":
        control_ip = "192.0.2.10"
        ordinary_client(control_ip, 5)

        brute_ip = "198.51.100.10"
        label(brute_ip, "malicious")
        events.extend(
            _event(
                brute_ip,
                10 + index,
                endpoint="/api/login",
                method="POST",
                status_code=401,
                bytes_sent=280,
                user_agent="scenario-brute-client",
            )
            for index in range(25)
        )

        sql_ip = "198.51.100.11"
        label(sql_ip, "malicious")
        payloads = [
            "/api/products?id=1%20UNION%20SELECT%20name%20FROM%20users",
            "/api/search?q=';DROP%20TABLE%20orders;--",
            "/api/products?id=1'%20AND%20SLEEP(5)--",
        ]
        events.extend(
            _event(sql_ip, 40, index * 20, endpoint=path, status_code=403)
            for index, path in enumerate(payloads)
        )

        scan_ip = "198.51.100.12"
        label(scan_ip, "malicious")
        paths = ["/.env", "/.git/config", "/wp-admin", "/etc/passwd", "/backup.zip"]
        events.extend(
            _event(scan_ip, 60, index * 20, endpoint=path, status_code=404)
            for index, path in enumerate(paths)
        )

        transfer_ip = "198.51.100.13"
        label(transfer_ip, "malicious")
        events.extend(
            _event(
                transfer_ip,
                80,
                index * 20,
                endpoint=f"/api/export/records?page={index}",
                bytes_sent=7_000_000 + rng.randrange(100_000),
                user_agent="scenario-export-client",
            )
            for index in range(10)
        )
    elif kind == "low_and_slow_attacks":
        control_ip = "192.0.2.10"
        ordinary_client(control_ip, 5)

        auth_ip = "198.51.100.20"
        label(auth_ip, "malicious")
        events.extend(
            _event(
                auth_ip,
                5 + index * 2,
                endpoint="/api/login",
                method="POST",
                status_code=401,
                bytes_sent=280,
                user_agent="scenario-sparse-client",
            )
            for index in range(10)
        )

        scan_ip = "198.51.100.21"
        label(scan_ip, "malicious")
        paths = ["/.env", "/.git/config", "/wp-admin", "/etc/passwd"]
        events.extend(
            _event(scan_ip, 5 + index * 3, endpoint=path, status_code=404)
            for index, path in enumerate(paths)
        )
    else:
        raise ValueError(f"Unknown scenario kind: {kind}")

    rng.shuffle(events)
    return events, labels


def load_scenario_inputs(*, baseline_labels_file: str | Path) -> list[ScenarioInput]:
    """Build all scenario events and explicit labels without consulting detections."""
    inputs: list[ScenarioInput] = []
    for definition in SCENARIOS:
        if definition.kind == "legacy_baseline":
            labels_path = Path(baseline_labels_file)

            def reject_duplicate_keys(
                pairs: list[tuple[str, object]], source_path: Path = labels_path
            ) -> dict:
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError(
                            f"Duplicate JSON object key {key!r} in baseline ground-truth "
                            f"file {source_path}; remove the duplicate key."
                        )
                    result[key] = value
                return result

            dataset = json.loads(
                labels_path.read_text(encoding="utf-8"),
                object_pairs_hook=reject_duplicate_keys,
            )
            if not isinstance(dataset, dict) or not isinstance(
                dataset.get("labels"), dict
            ):
                raise ValueError(
                    f"Baseline ground-truth file {labels_path} must contain a 'labels' object."
                )
            labels = {ip: entry["label"] for ip, entry in dataset["labels"].items()}
            inputs.append(ScenarioInput(definition, [], labels))
            continue
        assert definition.seed is not None
        events, labels = _build_events(definition.kind, definition.seed)
        inputs.append(ScenarioInput(definition, events, labels))
    return inputs


def write_scenario_events(path: str | Path, events: list[dict]) -> None:
    """Write stable JSONL used as actual aggregator input."""
    with atomic_text_writer(path) as output:
        for event in events:
            output.write(json.dumps(event, sort_keys=True))
            output.write("\n")


def generate_legacy_baseline(path: str | Path) -> int:
    """Retain the original generator invocation and default baseline seed."""
    return generate_dataset(str(path), total_events=50_000, seed=DEFAULT_SEED)
