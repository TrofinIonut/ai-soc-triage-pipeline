import argparse
import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import BaseModel, Field

from output_paths import DEFAULT_OUTPUT_DIR, atomic_text_writer, prepare_output_path

DEFAULT_OUTPUT_FILE = DEFAULT_OUTPUT_DIR / "raw_security_logs.jsonl"
DEFAULT_EVENTS = 50000
DEFAULT_SEED = 42
DEFAULT_START_TIME = "2026-01-01T00:00:00Z"

BASE_NORMAL_LOGS = 49200
BASE_ATTACK_COUNTS = {
    "brute_force": 320,
    "sqli": 180,
    "recon": 250,
    "exfil": 50,
}
BASE_TOTAL = BASE_NORMAL_LOGS + sum(BASE_ATTACK_COUNTS.values())  # 50000

# Minimum events required: one per attack scenario (4) + at least one benign event.
MIN_ATTACK_PER_SCENARIO = 1
MIN_NORMAL_EVENTS = 1
MIN_TOTAL_EVENTS = (
    len(BASE_ATTACK_COUNTS) * MIN_ATTACK_PER_SCENARIO + MIN_NORMAL_EVENTS
)  # 5

NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 150)] + [
    f"10.0.0.{i}" for i in range(5, 80)
]
NORMAL_ENDPOINTS = [
    ("GET", "/index.html", 200),
    ("GET", "/api/products", 200),
    ("GET", "/api/profile", 200),
    ("POST", "/api/login", 200),
    ("GET", "/assets/app.js", 200),
    ("GET", "/api/orders", 200),
    ("GET", "/about", 200),
    ("GET", "/api/search?q=laptop", 200),
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/129.0",
]


class LogRecord(BaseModel):
    timestamp: str
    src_ip: str
    method: str
    endpoint: str
    status_code: int = Field(ge=100, le=599)
    bytes_sent: int = Field(ge=0)
    user_agent: str


def _scale_counts(total_events: int) -> dict[str, int]:
    """Scale attack event counts proportionally to total_events, preserving all scenarios."""
    if total_events <= 0:
        raise ValueError("--events must be a positive integer")
    if total_events < MIN_TOTAL_EVENTS:
        raise ValueError(
            f"--events {total_events} is too small: need at least {MIN_TOTAL_EVENTS} "
            f"({len(BASE_ATTACK_COUNTS)} attack scenarios x {MIN_ATTACK_PER_SCENARIO} "
            f"event each + {MIN_NORMAL_EVENTS} benign event)"
        )
    scale = total_events / BASE_TOTAL
    counts = {}
    for name, base_count in BASE_ATTACK_COUNTS.items():
        scaled = max(MIN_ATTACK_PER_SCENARIO, round(base_count * scale))
        counts[name] = scaled
    attack_total = sum(counts.values())
    if attack_total >= total_events:
        # Leave room for normal traffic; cap attacks at 90% of total.
        attack_total = max(1, int(total_events * 0.10))
        per_attack = max(
            MIN_ATTACK_PER_SCENARIO, attack_total // len(BASE_ATTACK_COUNTS)
        )
        counts = {name: per_attack for name in BASE_ATTACK_COUNTS}
        attack_total = sum(counts.values())
    normal_count = total_events - attack_total
    if normal_count < MIN_NORMAL_EVENTS:
        raise ValueError(
            f"--events {total_events} is too small: after attack allocation, "
            f"only {normal_count} benign event(s) remain; need at least {MIN_NORMAL_EVENTS}"
        )
    counts["normal"] = normal_count
    return counts


def _build_logs(counts: dict[str, int], seed: int, start_time: datetime) -> list[dict]:
    random.seed(seed)
    logs: list[dict] = []

    # 1. Normal background traffic
    for _ in range(counts["normal"]):
        method, path, status = random.choice(NORMAL_ENDPOINTS)
        ts = start_time + timedelta(seconds=random.randint(0, 7200))
        logs.append(
            {
                "timestamp": ts.isoformat(),
                "src_ip": random.choice(NORMAL_IPS),
                "method": method,
                "endpoint": path,
                "status_code": status,
                "bytes_sent": random.randint(400, 15000),
                "user_agent": random.choice(USER_AGENTS),
            }
        )

    # 2. Credential brute-force against /api/login
    attacker_bf = "185.220.101.42"
    bf_start = start_time + timedelta(minutes=35)
    for i in range(counts["brute_force"]):
        logs.append(
            {
                "timestamp": (bf_start + timedelta(milliseconds=i * 400)).isoformat(),
                "src_ip": attacker_bf,
                "method": "POST",
                "endpoint": "/api/login",
                "status_code": 401,
                "bytes_sent": 280,
                "user_agent": "python-requests/2.31.0",
            }
        )

    # 3. SQL injection probing
    attacker_sqli = "45.133.1.99"
    sqli_payloads = [
        "/api/products?id=1'%20OR%20'1'='1",
        "/api/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--",
        "/api/search?q=';DROP%20TABLE%20orders;--",
        "/api/products?id=1'%20AND%20SLEEP(5)--",
    ]
    sqli_start = start_time + timedelta(minutes=60)
    for i in range(counts["sqli"]):
        logs.append(
            {
                "timestamp": (sqli_start + timedelta(seconds=i * 2)).isoformat(),
                "src_ip": attacker_sqli,
                "method": "GET",
                "endpoint": random.choice(sqli_payloads),
                "status_code": random.choice([403, 500]),
                "bytes_sent": 512,
                "user_agent": "sqlmap/1.8.4#stable",
            }
        )

    # 4. Directory & sensitive file enumeration (Gobuster-style recon)
    attacker_recon = "91.240.118.17"
    recon_paths = [
        "/.env",
        "/wp-admin",
        "/.git/config",
        "/etc/passwd",
        "/backup.zip",
        "/admin/login",
    ]
    recon_start = start_time + timedelta(minutes=80)
    for i in range(counts["recon"]):
        logs.append(
            {
                "timestamp": (
                    recon_start + timedelta(milliseconds=i * 600)
                ).isoformat(),
                "src_ip": attacker_recon,
                "method": "GET",
                "endpoint": random.choice(recon_paths),
                "status_code": 404,
                "bytes_sent": 320,
                "user_agent": "Gobuster/3.6",
            }
        )

    # 5. Data exfiltration / API scraping
    attacker_exfil = "103.85.24.11"
    exfil_start = start_time + timedelta(minutes=100)
    for i in range(counts["exfil"]):
        logs.append(
            {
                "timestamp": (exfil_start + timedelta(seconds=i * 3)).isoformat(),
                "src_ip": attacker_exfil,
                "method": "GET",
                "endpoint": f"/api/export/users?page={i + 1}",
                "status_code": 200,
                "bytes_sent": random.randint(4_500_000, 8_000_000),
                "user_agent": "curl/8.4.0",
            }
        )

    random.shuffle(logs)
    return logs


def _validate_records(records: list[dict]) -> list[dict]:
    validated = []
    for idx, record in enumerate(records):
        try:
            LogRecord(**record)
        except Exception as exc:
            print(f"[ERROR] Invalid log record at index {idx}: {exc}", file=sys.stderr)
            raise
        validated.append(record)
    return validated


def generate_dataset(
    output_file: str | Path = DEFAULT_OUTPUT_FILE,
    total_events: int = DEFAULT_EVENTS,
    seed: int = DEFAULT_SEED,
    start_time: datetime | None = None,
) -> int:
    if start_time is None:
        start_time = datetime.fromisoformat(DEFAULT_START_TIME)

    counts = _scale_counts(total_events)
    output_path = prepare_output_path(output_file)
    logs = _build_logs(counts, seed, start_time)
    _validate_records(logs)

    with atomic_text_writer(output_path) as f:
        f.writelines(json.dumps(entry) + "\n" for entry in logs)

    print(f"[OK] Generated {len(logs)} logs in {output_path}")
    print(f"    seed={seed} start_time={start_time.isoformat()} attack_counts={counts}")
    return len(logs)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate synthetic security telemetry"
    )
    parser.add_argument(
        "--output", default=DEFAULT_OUTPUT_FILE, help="Output JSONL file path"
    )
    parser.add_argument(
        "--events",
        type=int,
        default=DEFAULT_EVENTS,
        help="Total number of events to generate",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Random seed")
    parser.add_argument(
        "--start-time",
        default=None,
        help="Fixed UTC start timestamp (ISO 8601, e.g. 2026-01-01T00:00:00Z)",
    )
    args = parser.parse_args()

    start_time = None
    if args.start_time:
        start_time = datetime.fromisoformat(args.start_time)

    generate_dataset(
        output_file=args.output,
        total_events=args.events,
        seed=args.seed,
        start_time=start_time,
    )


if __name__ == "__main__":
    main()
