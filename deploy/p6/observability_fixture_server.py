"""Synthetic monotonic metrics for an isolated local Prometheus rules fixture."""

import json
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

CONTROL = Path("/fixture/control.json")
BUCKETS: list[float] = json.loads(
    Path("/fixture/buckets.json").read_text(encoding="ascii")
)
STARTED = time.time()
ROLES = ("edge-app-01", "edge-app-02")
# Model a collection that finished before Prometheus began this scrape. A
# heartbeat stamped while rendering the response can be slightly later than
# Prometheus's sample/evaluation timestamp and look like a future collection.
# This offset belongs only to the synthetic fixture, not the real collector.
SYNTHETIC_COLLECTION_AGE_SECONDS = 2.0


class Samples:
    def __init__(self) -> None:
        self.previous = time.monotonic()
        self.values: dict[str, float] = defaultdict(float)

    def advance(
        self, mode: str, heartbeat: str = "normal", quality: str = "accepted"
    ) -> str:
        now = time.monotonic()
        duration = max(0, now - self.previous)
        self.previous = now
        rate = 100_000.0 if mode == "recovery" else 100.0
        for result in ("accepted", "invalid", "legacy"):
            amount = duration * rate * 3 if result == "accepted" else 0.0
            if result == quality and result != "accepted":
                amount = duration
            self.values[
                f'campus_ingress_collector_events_total{{result="{result}"}}'
            ] += amount
        for operation in ("menu_api", "order_create", "order_history"):
            for outcome, fraction, code in (
                ("success", 0.9 if mode == "bad" else 1.0, "2xx"),
                ("server_error", 0.1 if mode == "bad" else 0.0, "5xx"),
            ):
                amount = duration * rate * fraction
                labels = f'operation="{operation}",outcome="{outcome}"'
                self.values[
                    f'campus_ingress_requests_total{{{labels},code_class="{code}"}}'
                ] += amount
                latency = 2.0 if mode == "bad" else 0.05
                self.values[f"campus_ingress_duration_seconds_count{{{labels}}}"] += (
                    amount
                )
                self.values[f"campus_ingress_duration_seconds_sum{{{labels}}}"] += (
                    amount * latency
                )
                for bound in BUCKETS:
                    key = f'campus_ingress_duration_seconds_bucket{{{labels},le="{bound:g}"}}'
                    self.values[key] += amount if latency <= bound else 0
                self.values[
                    f'campus_ingress_duration_seconds_bucket{{{labels},le="+Inf"}}'
                ] += amount
        output = (
            "# TYPE campus_ingress_requests_total counter\n"
            "# TYPE campus_ingress_duration_seconds histogram\n"
            "# TYPE campus_ingress_collector_events_total counter\n"
            "# TYPE campus_ingress_collector_started_timestamp_seconds gauge\n"
            f"campus_ingress_collector_started_timestamp_seconds {STARTED:.6f}\n"
        )
        if heartbeat != "missing":
            last_success = time.time() - (
                120 if heartbeat == "stale" else SYNTHETIC_COLLECTION_AGE_SECONDS
            )
            output += (
                "# TYPE campus_ingress_collector_last_success_timestamp_seconds gauge\n"
                f"campus_ingress_collector_last_success_timestamp_seconds {last_success:.6f}\n"
            )
        return output + "".join(
            f"{key} {value:.9f}\n"
            for key, value in sorted(self.values.items())
            if quality != "missing"
            or key != 'campus_ingress_collector_events_total{result="legacy"}'
        )


class Exporter(BaseHTTPRequestHandler):
    lock: ClassVar[threading.Lock] = threading.Lock()
    samples: ClassVar[dict[str, Samples]] = {role: Samples() for role in ROLES}

    def do_GET(self) -> None:
        role = self.path.split("/")[1] if self.path.startswith("/") else ""
        if self.path != f"/{role}/metrics" or role not in self.samples:
            self.send_error(404)
            return
        with self.lock:
            control = json.loads(CONTROL.read_text(encoding="utf-8"))
            mode = control["mode"]
            if mode not in {"normal", "bad", "recovery"}:
                self.send_error(503)
                return
            heartbeat = (
                control.get("heartbeat", "normal") if role == ROLES[1] else "normal"
            )
            quality = control.get("quality_by_node", {}).get(role, "accepted")
            body = (
                self.samples[role]
                .advance(mode, heartbeat, quality)
                .replace('operation="', f'app="{role}",operation="')
                .encode()
            )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_arguments: object) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Exporter).serve_forever()
