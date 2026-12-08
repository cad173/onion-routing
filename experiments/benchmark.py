import argparse
import csv
import json
import platform
import random
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.metadata import version
from itertools import product
from pathlib import Path
from time import perf_counter_ns

from client import ENCRYPTED_PATHS, PATHS, request_http_fixture, send_request
from protocol.crypto import DEFAULT_KEY_DIR, NONCE_SIZE, TAG_SIZE, load_keys
from protocol.framing import TIMEOUT
from protocol.http_fixture import FIXTURES, STATUS_BYTES


WARMUPS = 3
TRIALS = 20
SIZES_KIB = (1, 16, 64)
WORKLOADS = ("text", "http")
CSV_FIELDS = (
    "run_id", "config", "hops", "encrypted", "traffic", "payload_bytes", "trial",
    "status", "rtt_ms", "response_bytes", "wire_frame_bytes", "seed",
)


@dataclass(frozen=True)
class Case:
    config: str
    path: tuple[str, ...]
    encrypted: bool
    traffic: str
    payload_bytes: int
    request: bytes


def build_cases(workloads, sizes_kib):
    fixtures_by_size = {fixture.size: fixture_id for fixture_id, fixture in FIXTURES.items()}
    requests = []
    for traffic, size_kib in product(workloads, sizes_kib):
        payload_bytes = size_kib * 1024
        request = b"A" * payload_bytes if traffic == "text" else fixtures_by_size[payload_bytes]
        requests.append((traffic, payload_bytes, request))

    cases = []
    for config, path in (PATHS | ENCRYPTED_PATHS).items():
        encrypted = config in ENCRYPTED_PATHS
        for traffic, payload_bytes, request in requests:
            cases.append(Case(config, path, encrypted, traffic, payload_bytes, request))
    return cases


def run_trial(case, addresses, keys):
    case_keys = keys if case.encrypted else None
    start = perf_counter_ns()
    try:
        if case.traffic == "text":
            response = send_request(case.request, case.path, addresses, case_keys)
            if response != case.request:
                raise ValueError("Text response differs from the request")
        else:
            response = request_http_fixture(case.request, case.path, addresses, case_keys)
    except Exception as error:
        elapsed_ns = perf_counter_ns() - start
        return type(error).__name__, elapsed_ns, 0
    return "ok", perf_counter_ns() - start, len(response)


def frame_byte_count(case, response_bytes):
    hops = len(case.path)
    if case.traffic == "http" and not hops:
        return None

    prefix_bytes = 4
    frame_bytes = 2 * prefix_bytes + len(case.request) + response_bytes
    if hops:
        frame_bytes += 1 + hops  # Request mode byte and one action ID per relay.
    if case.traffic == "http":
        frame_bytes += STATUS_BYTES
    if case.encrypted:
        frame_bytes += 2 * hops * (NONCE_SIZE + TAG_SIZE)
    return frame_bytes


def record_trials(filename, cases, rounds, addresses, keys, run_id, seed, *, rng=None):
    cases = list(cases)
    failures = 0
    with filename.open("x", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(CSV_FIELDS)
        for trial in range(1, rounds + 1):
            if rng is not None:
                rng.shuffle(cases)
            for case in cases:
                status, elapsed_ns, response_bytes = run_trial(case, addresses, keys)
                frame_bytes = None
                if status == "ok":
                    frame_bytes = frame_byte_count(case, response_bytes)
                else:
                    failures += 1
                writer.writerow((
                    run_id, case.config, len(case.path), int(case.encrypted), case.traffic,
                    case.payload_bytes, trial, status, f"{elapsed_ns / 1_000_000:.6f}", response_bytes,
                    frame_bytes, seed,
                ))
            output.flush()
    return failures


def current_commit():
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description="Benchmark text and local HTTP across C0–C6")
    parser.add_argument("--config", type=Path, default=Path("config/local.json"))
    parser.add_argument("--keys", type=Path, default=DEFAULT_KEY_DIR / "client.json")
    parser.add_argument("--traffic", choices=WORKLOADS, help="Run only this workload")
    parser.add_argument("--size-kib", type=int, choices=SIZES_KIB, help="Run only this body size")
    parser.add_argument("--seed", type=int, default=42, help="Seed for measured trial order")
    parser.add_argument("--output-dir", type=Path, default=Path("results"))
    parser.add_argument("--lab-metadata", type=Path, help="JSON file with VM and host details")
    args = parser.parse_args()

    workloads = (args.traffic,) if args.traffic else WORKLOADS
    sizes = (args.size_kib,) if args.size_kib else SIZES_KIB
    cases = build_cases(workloads, sizes)
    started = datetime.now(timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%S.%fZ")
    run_dir = args.output_dir / run_id

    try:
        addresses = json.loads(args.config.read_text(encoding="utf-8"))
        keys = load_keys(args.keys, PATHS["C3"])
        lab = None
        if args.lab_metadata:
            lab = json.loads(args.lab_metadata.read_text(encoding="utf-8"))
        run_dir.mkdir(parents=True)
        metadata = {
            "run_id": run_id,
            "started_at_utc": started.isoformat(),
            "commit": current_commit(),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cryptography": version("cryptography"),
            "lab": lab,
            "addresses": addresses,
            "socket_timeout_s": TIMEOUT,
            "seed": args.seed,
            "workloads": workloads,
            "sizes_kib": sizes,
            "warmups_per_case": WARMUPS,
            "trials_per_case": TRIALS,
            "case_count": len(cases),
        }
        (run_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8",
        )

        print(f"Running {len(cases)} cases. Results directory is {run_dir}", flush=True)
        warmup_failures = record_trials(
            run_dir / "warmups.csv", cases, WARMUPS, addresses, keys, run_id, args.seed,
        )
        failures = record_trials(
            run_dir / "benchmark.csv", cases, TRIALS, addresses, keys, run_id, args.seed,
            rng=random.Random(args.seed),
        )
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")

    print(
        f"Recorded {len(cases) * TRIALS} measured trials with {failures} failures "
        f"and {len(cases) * WARMUPS} warm-ups with {warmup_failures} failures."
    )
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
