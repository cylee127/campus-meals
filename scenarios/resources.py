"""Bounded, read-only Linux resource samples on the reviewed load generator."""

import argparse
import datetime as dt
import json
import math
import signal
import socket
import time
from pathlib import Path
from typing import Any

from scenarios.endpoint import verify_endpoint


def read_sample(proc: Path = Path("/proc")) -> dict[str, Any]:
    memory = {}
    for line in (proc / "meminfo").read_text().splitlines():
        fields = line.split()
        if fields[0] in {"MemTotal:", "MemAvailable:", "SwapTotal:", "SwapFree:"}:
            if len(fields) != 3 or fields[2] != "kB":
                raise ValueError("Unexpected memory units.")
            memory[fields[0][:-1]] = int(fields[1])
    if set(memory) != {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
        raise ValueError("Incomplete memory sample.")
    cpu_line = (proc / "stat").read_text().splitlines()[0].split()
    if cpu_line[0] != "cpu" or len(cpu_line) < 9:
        raise ValueError("Incomplete aggregate CPU sample.")
    # guest/guest_nice are already included in user/nice; do not double-count.
    cpu = [int(value) for value in cpu_line[1:9]]
    network = {}
    for line in (proc / "net/dev").read_text().splitlines()[2:]:
        name, counters = line.split(":", 1)
        fields = counters.split()
        if len(fields) != 16:
            raise ValueError("Incomplete interface counters.")
        network[name.strip()] = {
            "rx_bytes": int(fields[0]),
            "rx_drops": int(fields[3]),
            "tx_bytes": int(fields[8]),
            "tx_drops": int(fields[11]),
        }
    load = [float(value) for value in (proc / "loadavg").read_text().split()[:3]]
    if len(load) != 3 or not all(math.isfinite(v) and v >= 0 for v in load):
        raise ValueError("Invalid load average.")
    return {
        "memory_kib": memory,
        "cpu_total_ticks": sum(cpu),
        "cpu_idle_ticks": cpu[3] + cpu[4],
        "load_average": load,
        "network": network,
    }


def validate_window(seconds: int, interval: float) -> None:
    if (
        type(seconds) is not int
        or not 1 <= seconds <= 7200
        or not math.isfinite(interval)
        or not 1 <= interval <= 10
    ):
        raise ValueError("Use 1–7200 seconds and a finite 1–10 second interval.")


def collect(
    output: Path, seconds: int, interval: float, endpoint: dict[str, Any]
) -> None:
    validate_window(seconds, interval)
    stop = False

    def terminate(_number: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    previous = {s: signal.signal(s, terminate) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        with output.open("x", encoding="utf-8") as stream:
            stream.write(
                json.dumps(
                    {
                        "kind": "manifest",
                        "endpoint": endpoint,
                        "duration_seconds": seconds,
                        "interval_seconds": interval,
                    }
                )
                + "\n"
            )
            started = time.monotonic()
            index = 0
            while not stop and time.monotonic() - started < seconds:
                elapsed = time.monotonic() - started
                row = {
                    "kind": "sample",
                    "index": index,
                    "utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "elapsed_seconds": elapsed,
                    **read_sample(),
                }
                stream.write(json.dumps(row, allow_nan=False) + "\n")
                stream.flush()
                index += 1
                delay = min(interval, max(0, seconds - (time.monotonic() - started)))
                time.sleep(delay)
            stream.write(
                json.dumps(
                    {
                        "kind": "complete",
                        "samples": index,
                        "interrupted": stop,
                        "elapsed_seconds": time.monotonic() - started,
                    }
                )
                + "\n"
            )
    finally:
        for s, handler in previous.items():
            signal.signal(s, handler)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-inventory", type=Path, required=True)
    parser.add_argument("--ingress-ip", required=True)
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--interval", type=float, default=1)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    validate_window(args.seconds, args.interval)
    raw = args.project_inventory.read_bytes()
    if len(raw) > 65536:
        parser.error("Inventory is too large.")
    endpoint = verify_endpoint(
        json.loads(raw),
        kind="fixed-ingress",
        address=args.ingress_ip,
        hostname=socket.gethostname(),
        instance_id=Path("/var/lib/cloud/data/instance-id").read_text().strip(),
        resolved={
            str(r[4][0])
            for r in socket.getaddrinfo("campus-meals.test", 443, socket.AF_INET)
        },
        now=dt.datetime.now(dt.timezone.utc),
    )
    collect(args.output, args.seconds, args.interval, endpoint)


if __name__ == "__main__":
    main()
