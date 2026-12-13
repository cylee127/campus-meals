"""Verify real Prometheus/Grafana rules and reloads using local fixtures only."""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

from deploy.p6.dashboard_contract import load_dashboard, validate_dashboard
from deploy.p6.edge_metrics import BUCKETS

DOCKER = ("docker", "--context", "desktop-linux")
LABEL = "campus-meals.observe-check"
ALERTS = ("CampusBusinessHttpErrors", "CampusMenuLatency", "CampusOrderCreateLatency")
API_PROGRAM = """import base64,json,sys,urllib.error,urllib.request
from pathlib import Path
url,method,authenticated,body=sys.argv[1:]
headers={}
payload=None if body=='null' else body.encode()
if payload is not None:
    headers['Content-Type']='application/json'
if authenticated=='yes':
    password=Path('/fixture/private/admin-password').read_text().strip()
    headers['Authorization']='Basic '+base64.b64encode(('admin:'+password).encode()).decode()
try:
    request=urllib.request.Request(url,method=method,headers=headers,data=payload)
    with urllib.request.urlopen(request,timeout=5) as response:
        content=response.read().decode()
        print(json.dumps({'status':response.status,'body':json.loads(content) if content else None}))
except urllib.error.HTTPError as error:
    print(json.dumps({'status':error.code,'body':None}))
"""


def save(path: Path, value: Any) -> None:
    temporary = path.with_name(path.name + ".part")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


class Fixture:
    def __init__(self, output: Path) -> None:
        self.repo = Path(__file__).resolve().parents[2]
        self.directory = output.resolve()
        self.directory.mkdir(parents=True, exist_ok=False)
        self.run_id = "cm-observe-" + uuid4().hex[:16]
        self.network = self.run_id + "-net"
        self.containers: list[str] = []
        self.volumes: list[str] = []
        self.monitor_args: dict[str, tuple[str, ...]] = {}
        self.steps: list[dict[str, Any]] = []
        self.timeline: list[dict[str, Any]] = []
        self.zero = time.monotonic()
        self.prom = self.run_id + "-prom"
        self.graf = self.run_id + "-graf"
        self.client = self.run_id + "-client"
        self.exporter = self.run_id + "-exporter"

    def docker(
        self, *args: str, timeout: float = 30, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [*DOCKER, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            env={**os.environ, "MSYS_NO_PATHCONV": "1"},
        )
        if check and result.returncode:
            raise RuntimeError(
                f"Local Docker {args[0]} failed with exit {result.returncode}."
            )
        return result

    def emit(self, step: str, **data: Any) -> None:
        row = dict(step=step, **data)
        self.steps.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)

    def run(self, name: str, *args: str) -> None:
        self.containers.append(name)
        self.docker(
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"{LABEL}={self.run_id}",
            "--network",
            self.network,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            *args,
        )

    def api(
        self,
        service: str,
        path: str,
        *,
        method: str = "GET",
        authenticated: bool = False,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        host, port = (self.prom, 9090) if service == "prom" else (self.graf, 3000)
        result = self.docker(
            "exec",
            self.client,
            "python",
            "-c",
            API_PROGRAM,
            f"http://{host}:{port}{path}",
            method,
            "yes" if authenticated else "no",
            json.dumps(body),
            timeout=10,
        )
        value: dict[str, Any] = json.loads(result.stdout)
        return value

    def prom_data(self, path: str) -> Any:
        response = self.api("prom", path)
        if response["status"] != 200 or response["body"]["status"] != "success":
            raise RuntimeError("The local Prometheus API query failed.")
        return response["body"]["data"]

    def prepare(self) -> None:
        for image in (
            "python:3.13.9-slim-bookworm",
            "prom/prometheus:v3.5.0",
            "grafana/grafana:12.3.0",
        ):
            if self.docker("image", "inspect", image, check=False).returncode:
                self.docker("pull", image, timeout=300)
        self.docker(
            "network",
            "create",
            "--internal",
            "--label",
            f"{LABEL}={self.run_id}",
            self.network,
        )
        private = self.directory / "private"
        private.mkdir(mode=0o700)
        password = private / "admin-password"
        password.write_text(
            secrets.token_hex(24) + "\n", encoding="ascii", newline="\n"
        )
        password.chmod(0o600)
        shutil.copyfile(
            self.repo / "deploy/p6/observability_fixture_server.py",
            self.directory / "observability_fixture_server.py",
        )
        save(self.directory / "buckets.json", list(BUCKETS))
        save(self.directory / "control.json", {"mode": "normal"})
        prom_dir, graf_dir = self.directory / "prometheus", self.directory / "grafana"
        prom_dir.mkdir()
        graf_dir.mkdir()
        shutil.copyfile(self.repo / "deploy/p6/alerts.yml", prom_dir / "alerts.yml")
        self.original_rules = (prom_dir / "alerts.yml").read_text(encoding="utf-8")
        shutil.copyfile(
            self.repo / "deploy/p6/dashboard.json", graf_dir / "dashboard.json"
        )
        self.original_dashboard = load_dashboard(graf_dir / "dashboard.json")
        (prom_dir / "prometheus.yml").write_text(
            "global: {scrape_interval: 2s, evaluation_interval: 2s}\n"
            'rule_files: ["/etc/campus-prom/alerts.yml"]\n'
            "scrape_configs:\n  - job_name: campus\n    static_configs:\n"
            + "".join(
                f'      - targets: ["{self.exporter}:8000"]\n        labels: {{node: {role}, instance: "{role}:9100", __metrics_path__: /{role}/metrics}}\n'
                for role in ("edge-app-01", "edge-app-02")
            ),
            encoding="utf-8",
            newline="\n",
        )
        provisioning = graf_dir / "provisioning"
        (provisioning / "datasources").mkdir(parents=True)
        (provisioning / "dashboards").mkdir()
        (provisioning / "datasources/campus.yml").write_text(
            "apiVersion: 1\ndatasources:\n  - name: Campus Prometheus\n    uid: campus-prom\n"
            "    type: prometheus\n    access: proxy\n"
            f"    url: http://{self.prom}:9090\n    isDefault: true\n    editable: false\n",
            encoding="utf-8",
        )
        (provisioning / "dashboards/campus.yml").write_text(
            "apiVersion: 1\nproviders:\n  - name: campus-meals\n    folder: Campus Meals\n"
            "    type: file\n    updateIntervalSeconds: 1\n"
            "    options: {path: /etc/campus-dashboards}\n",
            encoding="utf-8",
        )
        mount = f"{self.directory.as_posix()}:/fixture:ro"
        self.run(
            self.exporter,
            "--read-only",
            "-v",
            mount,
            "--entrypoint",
            "python",
            "python:3.13.9-slim-bookworm",
            "/fixture/observability_fixture_server.py",
        )
        self.run(
            self.client,
            "--read-only",
            "-v",
            mount,
            "--entrypoint",
            "sleep",
            "python:3.13.9-slim-bookworm",
            "infinity",
        )
        for service, owner in (("prometheus", 65534), ("grafana", 472)):
            volume = f"{self.run_id}-{service}"
            if self.docker("volume", "inspect", volume, check=False).returncode == 0:
                raise RuntimeError("A fixture volume already exists; refusing reuse.")
            self.docker("volume", "create", "--label", f"{LABEL}={self.run_id}", volume)
            self.volumes.append(volume)
            self.docker(
                "run",
                "--rm",
                "--network",
                "none",
                "--user",
                "0:0",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CHOWN",
                "--cap-add",
                "FOWNER",
                "--security-opt",
                "no-new-privileges",
                "--read-only",
                "--mount",
                f"type=volume,source={volume},target=/data,volume-nocopy",
                "python:3.13.9-slim-bookworm",
                "python",
                "-c",
                f"import os; os.chown('/data', {owner}, {owner}); os.chmod('/data', 0o750)",
            )
        self.monitor_args[self.prom] = (
            "--read-only",
            "--mount",
            f"type=volume,source={self.volumes[0]},target=/prometheus,volume-nocopy",
            "--tmpfs",
            "/tmp",
            "-v",
            f"{prom_dir.as_posix()}:/etc/campus-prom:ro",
            "prom/prometheus:v3.5.0",
            "--config.file=/etc/campus-prom/prometheus.yml",
            "--storage.tsdb.path=/prometheus",
            "--web.listen-address=0.0.0.0:9090",
        )
        self.monitor_args[self.graf] = (
            "--read-only",
            "--mount",
            f"type=volume,source={self.volumes[1]},target=/var/lib/grafana,volume-nocopy",
            "--tmpfs",
            "/tmp",
            "-v",
            f"{graf_dir.as_posix()}:/etc/campus-dashboards:ro",
            "-v",
            f"{provisioning.as_posix()}:/etc/grafana/provisioning:ro",
            "-v",
            f"{password.as_posix()}:/run/secrets/admin-password:ro",
            "-e",
            "GF_SECURITY_ADMIN_PASSWORD__FILE=/run/secrets/admin-password",
            "-e",
            "GF_AUTH_ANONYMOUS_ENABLED=false",
            "-e",
            "GF_USERS_ALLOW_SIGN_UP=false",
            "grafana/grafana:12.3.0",
        )
        for name, args in self.monitor_args.items():
            self.run(name, *args)
        self.wait_ready()
        self.emit("fixture_ready", targets=2, host_ports_published=0)

    def wait_ready(self) -> None:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                targets = self.prom_data("/api/v1/targets")["activeTargets"]
                dashboard = self.api(
                    "graf", "/api/dashboards/uid/campus-meals", authenticated=True
                )
                if (
                    len(targets) == 2
                    and all(row["health"] == "up" for row in targets)
                    and dashboard["status"] == 200
                ):
                    break
            except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired):
                pass
            time.sleep(1)
        else:
            raise RuntimeError(
                "The isolated Prometheus/Grafana fixture did not become ready."
            )

    def check_storage_persistence(self) -> None:
        historical = "/api/v1/query?" + urlencode(
            {
                "query": "campus_ingress_collector_last_success_timestamp_seconds",
                "time": str(time.time()),
            }
        )
        before = self.prom_data(historical)["result"]
        if len(before) != 2:
            raise RuntimeError(
                "Both ingress time series are required before recreation."
            )
        folder = {"uid": self.run_id, "title": "Named volume persistence"}
        created = self.api(
            "graf", "/api/folders", method="POST", authenticated=True, body=folder
        )
        if created["status"] != 200:
            raise RuntimeError(
                "The non-provisioned Grafana fixture folder was not saved."
            )
        old_ids = {
            name: self.docker("inspect", "--format", "{{.Id}}", name).stdout.strip()
            for name in self.monitor_args
        }
        for action in ("restart", "recreate"):
            for name, args in self.monitor_args.items():
                if action == "restart":
                    self.docker("restart", "--time", "30", name, timeout=45)
                else:
                    self.docker("stop", "--time", "30", name, timeout=45)
                    self.docker("rm", name)
                    self.run(name, *args)
                    new_id = self.docker(
                        "inspect", "--format", "{{.Id}}", name
                    ).stdout.strip()
                    if old_ids[name] == new_id:
                        raise RuntimeError(
                            "The monitoring container was not recreated."
                        )
            self.wait_ready()
            after = self.prom_data(historical)["result"]
            saved = self.api("graf", f"/api/folders/{self.run_id}", authenticated=True)
            if (
                sorted(before, key=lambda row: json.dumps(row, sort_keys=True))
                != sorted(after, key=lambda row: json.dumps(row, sort_keys=True))
                or saved["status"] != 200
                or any(saved["body"][key] != value for key, value in folder.items())
                or saved["body"]["id"] != created["body"]["id"]
            ):
                raise RuntimeError(
                    "Monitoring data did not survive the container change."
                )
            self.emit(
                "named_volume_" + action,
                prometheus_historical_series=2,
                grafana_database_preserved=True,
                volumes_preserved=2,
            )

    def assert_dashboard(self, expected: dict[str, Any]) -> None:
        validate_dashboard(expected)
        if self.api("graf", "/api/dashboards/uid/campus-meals")["status"] != 401:
            raise RuntimeError("Anonymous dashboard access must be rejected.")
        dashboard = self.api(
            "graf", "/api/dashboards/uid/campus-meals", authenticated=True
        )["body"]["dashboard"]
        validate_dashboard(dashboard)
        if dashboard["title"] != expected["title"]:
            raise RuntimeError(
                "Provisioned dashboard title did not match the saved file."
            )
        expected_panels = {panel["id"]: panel for panel in expected["panels"]}
        actual_panels = {panel["id"]: panel for panel in dashboard["panels"]}
        if set(expected_panels) != set(actual_panels):
            raise RuntimeError(
                "Provisioned dashboard panels differ from the reviewed file."
            )
        queries = 0
        for identity, panel in expected_panels.items():
            if panel["title"] != actual_panels[identity]["title"]:
                raise RuntimeError(
                    "A dashboard panel title differs from its reviewed definition."
                )
            expressions = {
                target["refId"]: target["expr"] for target in panel["targets"]
            }
            installed_expressions = {
                target["refId"]: target["expr"]
                for target in actual_panels[identity]["targets"]
            }
            if expressions != installed_expressions:
                raise RuntimeError(
                    "A provisioned dashboard query differs from its reviewed definition."
                )
            for target in panel.get("targets", []):
                expr = target.get("expr")
                if not expr:
                    continue
                response = self.api(
                    "graf",
                    "/api/datasources/proxy/uid/campus-prom/api/v1/query?"
                    + urlencode({"query": expr}),
                    authenticated=True,
                )
                if response["status"] != 200 or response["body"]["status"] != "success":
                    raise RuntimeError("A provisioned dashboard PromQL query failed.")
                queries += 1
        self.emit(
            "dashboard_verified",
            panels=len(expected_panels),
            queries=queries,
            anonymous_status=401,
        )

    def alert_states(self) -> dict[str, str]:
        groups = self.prom_data("/api/v1/rules?type=alert")["groups"]
        states = {
            rule["name"]: rule["state"]
            for group in groups
            for rule in group["rules"]
            if rule["name"] in ALERTS
        }
        if set(states) != set(ALERTS):
            raise RuntimeError(
                "The three reviewed HTTP/latency alert rules were not loaded."
            )
        for group in groups:
            for rule in group["rules"]:
                if rule["name"] in ALERTS and rule.get("health") != "ok":
                    raise RuntimeError("A local alert rule evaluation is unhealthy.")
                if rule["name"] in ALERTS:
                    duration = 60 if rule["name"] == ALERTS[0] else 180
                    if rule.get("duration") != duration:
                        raise RuntimeError(
                            "The reviewed alert hold duration has changed."
                        )
                    severity = "page" if rule["name"] == ALERTS[0] else "ticket"
                    if rule.get("labels", {}).get("severity") != severity:
                        raise RuntimeError("The reviewed alert severity has changed.")
        return states

    def wait_collection(self, complete: float, *, missing: bool) -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            result = self.prom_data(
                "/api/v1/query?"
                + urlencode({"query": "campus:ingress_collection_complete"})
            )["result"]
            ratio = self.prom_data(
                "/api/v1/query?"
                + urlencode({"query": "campus:business_5xx_ratio:rate5m"})
            )["result"]
            latency = self.prom_data(
                "/api/v1/query?"
                + urlencode({"query": "campus:operation_success_latency:p95_5m"})
            )["result"]
            if (
                result
                and float(result[0]["value"][1]) == complete
                and bool(ratio) != missing
                and bool(latency) != missing
            ):
                return
            time.sleep(1)
        raise RuntimeError(
            "Collector coverage did not gate HTTP recording rules as expected."
        )

    def check_collection_gates(self) -> None:
        for heartbeat in ("stale", "missing"):
            save(
                self.directory / "control.json",
                {"mode": "normal", "heartbeat": heartbeat},
            )
            self.wait_collection(0, missing=True)
            targets = self.prom_data("/api/v1/targets")["activeTargets"]
            if not all(row["health"] == "up" for row in targets):
                raise RuntimeError(
                    "The heartbeat test must keep both exporters available."
                )
            self.emit(
                "collector_coverage_gate",
                heartbeat=heartbeat,
                exporters_up=2,
                complete=0,
                business_ratio="no data",
            )
        save(self.directory / "control.json", {"mode": "normal"})
        self.wait_collection(1, missing=False)
        self.emit("collector_coverage_restored", complete=1)

    def quality_states(self) -> dict[str, str]:
        alerts = self.prom_data("/api/v1/alerts")["alerts"]
        return {
            alert["labels"]["node"]: alert["state"]
            for alert in alerts
            if alert["labels"].get("alertname") == "CampusIngressLogRejected"
        }

    def check_quality_gates(self) -> None:
        save(
            self.directory / "control.json",
            {"mode": "normal", "quality_by_node": {"edge-app-02": "missing"}},
        )
        self.wait_collection(0, missing=True)
        self.emit(
            "collector_quality_series_missing", complete=0, business_ratio="no data"
        )
        save(self.directory / "control.json", {"mode": "normal"})
        self.wait_collection(1, missing=False)
        if self.quality_states():
            raise RuntimeError("Clean fixture unexpectedly has a log rejection alert.")
        self.emit(
            "collector_quality_transition",
            states={"edge-app-01": "inactive", "edge-app-02": "inactive"},
        )
        save(
            self.directory / "control.json",
            {
                "mode": "normal",
                "quality_by_node": {"edge-app-01": "invalid", "edge-app-02": "legacy"},
            },
        )
        self.wait_collection(0, missing=True)
        seen: dict[str, set[str]] = {"edge-app-01": set(), "edge-app-02": set()}
        previous: dict[str, str] = {}
        deadline = time.monotonic() + 85
        while time.monotonic() < deadline:
            states = self.quality_states()
            if states != previous:
                self.emit(
                    "collector_quality_transition",
                    states=states,
                    elapsed_seconds=round(time.monotonic() - self.zero, 3),
                )
                previous = states
            for node, state in states.items():
                if node in seen:
                    seen[node].add(state)
            if all({"pending", "firing"} <= states for states in seen.values()):
                break
            time.sleep(3)
        else:
            raise RuntimeError(
                "Both invalid/legacy log rejection alerts must reach Pending and Firing."
            )
        targets = self.prom_data("/api/v1/targets")["activeTargets"]
        if not all(row["health"] == "up" for row in targets):
            raise RuntimeError("The quality test must keep both exporters available.")
        self.emit(
            "collector_quality_gate",
            invalid_node="edge-app-01",
            legacy_node="edge-app-02",
            exporters_up=2,
            complete=0,
            business_ratio="no data",
            alert_state="firing",
            clean_window_recovery="verified separately by the five-minute promtool regression",
        )

    def record_states(self) -> dict[str, str]:
        states = self.alert_states()
        if not self.timeline or states != self.timeline[-1]["states"]:
            row = {
                "elapsed_seconds": round(time.monotonic() - self.zero, 3),
                "utc": datetime.now(UTC).isoformat(),
                "states": states,
            }
            self.timeline.append(row)
            print(json.dumps({"step": "alert_transition", **row}), flush=True)
            save(self.directory / "alert-transitions.json", self.timeline)
        return states

    def snapshot(self, phase: str) -> None:
        observations: dict[str, Any] = {}
        for metric in (
            "campus:business_5xx_ratio:rate5m",
            "campus:business_requests:increase5m",
            "campus:operation_success_latency:p95_5m",
            "campus:operation_success_samples:increase5m",
            "campus:ingress_collection_complete",
        ):
            results = self.prom_data("/api/v1/query?" + urlencode({"query": metric}))[
                "result"
            ]
            observations[metric] = [
                {"labels": row["metric"], "value": float(row["value"][1])}
                for row in results
            ]
        self.emit("recording_snapshot", phase=phase, observations=observations)

    def check_transitions(self) -> None:
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            states = self.record_states()
            if set(states.values()) != {"inactive"}:
                raise RuntimeError(
                    "Healthy synthetic traffic unexpectedly triggered a service alert."
                )
            time.sleep(3)
        self.assert_dashboard(self.original_dashboard)
        self.snapshot("healthy")
        save(self.directory / "control.json", {"mode": "bad"})
        seen: dict[str, set[str]] = {name: set() for name in ALERTS}
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            states = self.record_states()
            for name, state in states.items():
                seen[name].add(state)
            if all({"pending", "firing"} <= values for values in seen.values()):
                break
            time.sleep(3)
        else:
            raise RuntimeError(
                "Real-time page/ticket rules did not reach Pending and Firing within the bounded test."
            )
        self.snapshot("firing")
        save(self.directory / "control.json", {"mode": "recovery"})
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            if set(self.record_states().values()) == {"inactive"}:
                break
            time.sleep(3)
        else:
            raise RuntimeError(
                "Synthetic recovery did not resolve the real alert rules."
            )
        self.snapshot("resolved")
        self.emit(
            "real_alert_transitions_passed",
            alerts=list(ALERTS),
            original_for_seconds={"page": 60, "ticket": 180},
            recovery_method="monotonic synthetic normal counters; no rule or threshold shortening",
        )

    def check_mount_replacement(self) -> None:
        path = self.directory / "inode-probe.txt"
        path.write_text("before", encoding="ascii")
        name = self.run_id + "-mount-probe"
        self.run(
            name,
            "--read-only",
            "-v",
            f"{path.as_posix()}:/single:ro",
            "-v",
            f"{self.directory.as_posix()}:/directory:ro",
            "--entrypoint",
            "sleep",
            "python:3.13.9-slim-bookworm",
            "infinity",
        )
        replacement = path.with_suffix(".replacement")
        replacement.write_text("after", encoding="ascii")
        os.replace(replacement, path)
        result = self.docker(
            "exec",
            name,
            "python",
            "-c",
            "import json; from pathlib import Path; print(json.dumps({'single_file':Path('/single').read_text(),'directory':Path('/directory/inode-probe.txt').read_text()}))",
        )
        observed = json.loads(result.stdout)
        if observed["directory"] != "after":
            raise RuntimeError("The directory bind did not expose atomic replacement.")
        self.emit("atomic_mount_replacement", **observed)

    def check_config_reload(self) -> None:
        folder = self.directory / "prometheus"
        broken = folder / "invalid.yml"
        broken.write_text("groups: [not-a-rule-group]\n", encoding="utf-8")
        refused = self.docker(
            "exec",
            self.prom,
            "/bin/promtool",
            "check",
            "rules",
            "/etc/campus-prom/invalid.yml",
            check=False,
        )
        if refused.returncode == 0:
            raise RuntimeError("An invalid rule candidate was accepted.")
        marker = "\n  - name: local_fixture_reload_marker\n    rules:\n      - record: campus_fixture_reload_version\n        expr: vector(2)\n"
        candidate = folder / "candidate.yml"
        candidate.write_text(
            self.original_rules + marker, encoding="utf-8", newline="\n"
        )
        self.docker(
            "exec",
            self.prom,
            "/bin/promtool",
            "check",
            "rules",
            "/etc/campus-prom/candidate.yml",
        )
        os.replace(candidate, folder / "alerts.yml")
        self.docker("kill", "--signal", "HUP", self.prom)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            result = self.prom_data(
                "/api/v1/query?" + urlencode({"query": "campus_fixture_reload_version"})
            )["result"]
            if result and float(result[0]["value"][1]) == 2:
                break
            time.sleep(1)
        else:
            raise RuntimeError(
                "The validated recording-rule update was not observed after HUP."
            )
        changed = dict(self.original_dashboard)
        changed["title"] = (
            self.original_dashboard["title"] + " (local reload verification)"
        )
        save(self.directory / "grafana/dashboard.json", changed)
        response = self.api(
            "graf",
            "/api/admin/provisioning/dashboards/reload",
            method="POST",
            authenticated=True,
        )
        if response["status"] != 200:
            raise RuntimeError("Grafana provisioning reload was rejected.")
        self.assert_dashboard(changed)
        candidate.write_text(self.original_rules, encoding="utf-8", newline="\n")
        os.replace(candidate, folder / "alerts.yml")
        self.docker("kill", "--signal", "HUP", self.prom)
        save(self.directory / "grafana/dashboard.json", self.original_dashboard)
        self.api(
            "graf",
            "/api/admin/provisioning/dashboards/reload",
            method="POST",
            authenticated=True,
        )
        self.assert_dashboard(self.original_dashboard)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            groups = self.prom_data("/api/v1/rules")["groups"]
            if not any(
                group["name"] == "local_fixture_reload_marker" for group in groups
            ):
                break
            time.sleep(1)
        else:
            raise RuntimeError("The original rule set was not restored.")
        self.emit(
            "config_reload_and_restore",
            invalid_rules_rejected=True,
            prometheus_hup=True,
            grafana_provisioning=True,
            originals_restored=True,
        )

    def cleanup(self) -> None:
        for name in reversed(self.containers):
            result = self.docker("container", "inspect", name, check=False)
            if (
                result.returncode == 0
                and json.loads(result.stdout)[0]["Config"].get("Labels", {}).get(LABEL)
                == self.run_id
            ):
                self.docker("rm", "-f", name)
        result = self.docker("network", "inspect", self.network, check=False)
        if (
            result.returncode == 0
            and json.loads(result.stdout)[0].get("Labels", {}).get(LABEL) == self.run_id
        ):
            self.docker("network", "rm", self.network)
        remaining = self.docker(
            "ps",
            "-a",
            "--filter",
            f"label={LABEL}={self.run_id}",
            "--format",
            "{{.Names}}",
        ).stdout.strip()
        if remaining:
            raise RuntimeError("Owned local fixture containers remain after cleanup.")
        for name in self.volumes:
            result = self.docker("volume", "inspect", name, check=False)
            if result.returncode == 0:
                if (
                    json.loads(result.stdout)[0].get("Labels", {}).get(LABEL)
                    != self.run_id
                ):
                    raise RuntimeError(
                        "Refusing to remove a volume owned by another run."
                    )
                self.docker("volume", "rm", name)
        remaining_volumes = self.docker(
            "volume",
            "ls",
            "--filter",
            f"label={LABEL}={self.run_id}",
            "--format",
            "{{.Name}}",
        ).stdout.strip()
        if remaining_volumes:
            raise RuntimeError("Owned fixture volumes remain after cleanup.")
        (self.directory / "private/admin-password").unlink(missing_ok=True)
        self.emit("cleanup", containers_remaining=0, volumes_remaining=0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    fixture = Fixture(args.output)
    passed = False
    try:
        fixture.prepare()
        fixture.check_mount_replacement()
        fixture.check_config_reload()
        fixture.check_transitions()
        fixture.check_collection_gates()
        fixture.check_quality_gates()
        fixture.check_storage_persistence()
        passed = True
    finally:
        fixture.cleanup()
        save(
            fixture.directory / "result.json",
            {
                "passed": passed,
                "run_id": fixture.run_id,
                "steps": fixture.steps,
                "transitions": fixture.timeline,
            },
        )
    print("local_observability_integration=PASS")


if __name__ == "__main__":
    main()
