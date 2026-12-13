"""Exercise both configs with the distro parser. No VIP or daemon is started."""

import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from deploy.p7.vip.render import EDGES, render
from deploy.p7.vip.w3 import baseline_configuration, configuration

# RFC 5737 TEST-NET-1. Only synthetic data is used here.
OUTPUTS = {
    "network_id": {"value": "documentation-network"},
    "candidate_vip": {"value": "192.0.2.200"},
    "inventory": {
        "value": {
            role: {"name": f"campus-meals-{role}", "private_ip": f"192.0.2.{pos}"}
            for pos, role in enumerate(EDGES, start=11)
        }
    },
}
RANGES = {
    "network_id": "documentation-network",
    "cidr": "192.0.2.0/24",
    "dhcp_ranges": [{"start": "192.0.2.40", "end": "192.0.2.180"}],
}


class VipConfiguration(unittest.TestCase):
    def test_w3_baseline_configs_parse_without_nginx_tracking(self) -> None:
        for role in EDGES:
            improved = configuration("192.0.2.200", "192.0.2.0/24", role, "eth0")
            content = baseline_configuration(improved)
            self.assertNotIn("check_local_ingress", content)
            self.assertNotIn("track_script", content)
            with tempfile.TemporaryDirectory() as folder:
                config = Path(folder, "w3-baseline.conf")
                config.write_text(content)
                result = subprocess.run(
                    ["keepalived", "--config-test", "--use-file", str(config)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                print(f"w3-baseline {role} config-test exit=0")

    def test_w3_temporary_configs_parse_with_master_backup_and_nginx_health(
        self,
    ) -> None:
        for role, state in zip(EDGES, ("MASTER", "BACKUP"), strict=True):
            content = configuration("192.0.2.200", "192.0.2.0/24", role, "eth0")
            self.assertIn("state " + state, content)
            self.assertIn("track_script", content)
            self.assertNotIn("unicast_", content)
            with tempfile.TemporaryDirectory() as folder:
                config = Path(folder, "w3.conf")
                config.write_text(content)
                result = subprocess.run(
                    ["keepalived", "--config-test", "--use-file", str(config)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                print(f"w3 {role} state={state} config-test exit=0")

    def test_both_edges_parse_and_only_use_the_expected_peer(self) -> None:
        for mode in ("multicast", "unicast"):
            for pos, role in enumerate(EDGES):
                content = render(OUTPUTS, RANGES, role, "eth0", mode=mode)
                self.assertIn(f"priority {(110, 100)[pos]}", content)
                if mode == "unicast":
                    self.assertIn(f"unicast_src_ip 192.0.2.{11 + pos}", content)
                    self.assertIn(
                        f"unicast_peer {{\n        192.0.2.{12 - pos}\n", content
                    )
                else:
                    self.assertNotIn("unicast_", content)
                with tempfile.TemporaryDirectory() as folder:
                    config = Path(folder, "keepalived.conf")
                    config.write_text(content)
                    checked = subprocess.run(
                        ["keepalived", "--config-test", "--use-file", str(config)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(checked.returncode, 0, checked.stderr)
                    print(f"{role} mode={mode} config-test exit=0")

    def test_rejects_unknown_or_overlapping_dhcp_and_another_network(self) -> None:
        bad_cases: tuple[dict[str, object], ...] = (
            {"dhcp_ranges": []},
            {"dhcp_ranges": [{"start": "192.0.2.199", "end": "192.0.2.220"}]},
            {"network_id": "different-network"},
        )
        for bad in bad_cases:
            with self.assertRaises(ValueError):
                render(OUTPUTS, RANGES | bad, EDGES[0], "eth0")

    def test_rejects_non_edge_roles(self) -> None:
        with self.assertRaises(ValueError):
            render(OUTPUTS, RANGES, "ops-01", "eth0")

    def check_response(
        self,
        expected_exit: int,
        body: bytes = b'{"status":"ok","component":"nginx"}',
        status: int = 200,
        header_delay: float = 0,
        byte_delay: float = 0,
        truncate: bool = False,
    ) -> float:
        requested_paths: list[str] = []

        class Fixture(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requested_paths.append(self.path)
                try:
                    time.sleep(header_delay)
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body) + int(truncate)))
                    self.end_headers()
                    if byte_delay:
                        for byte in body:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(byte_delay)
                    else:
                        self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, _format: str, *_args: object) -> None:
                pass

        with ThreadingHTTPServer(("127.0.0.1", 18081), Fixture) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                started = time.monotonic()
                result = subprocess.run(
                    ["/usr/local/lib/campus-meals/check-ingress"],
                    capture_output=True,
                    timeout=2,
                )
                elapsed = time.monotonic() - started
                self.assertEqual(result.returncode, expected_exit, result.stderr)
                self.assertEqual(requested_paths, ["/ingress-healthz"])
                return elapsed
            finally:
                server.shutdown()
                thread.join()

    def test_health_check_accepts_only_the_expected_json(self) -> None:
        self.check_response(0)
        for bad in (
            b"",
            b"not-json",
            b"{}",
            b'{"status":"ready"}',
            b'{"status":"ok","component":"app"}',
            b'{"status":"ok","component":"nginx","extra":true}',
            b'{"status":"ok","component":"nginx"}' + b" " * 512,
        ):
            with self.subTest(body=bad[:60]):
                self.check_response(1, body=bad)

    def test_health_check_rejects_non_200_and_truncated_bodies(self) -> None:
        for status in (204, 302, 404, 503):
            with self.subTest(status=status):
                self.check_response(1, status=status)
        self.check_response(1, truncate=True)

    def test_health_check_times_out_slow_headers(self) -> None:
        elapsed = self.check_response(1, header_delay=2)
        self.assertLess(elapsed, 1.8)

    def test_health_check_times_out_a_body_that_keeps_dripping_bytes(self) -> None:
        elapsed = self.check_response(1, byte_delay=0.08)
        self.assertLess(elapsed, 1.8)

    def test_health_check_fails_if_local_nginx_is_absent(self) -> None:
        checked = subprocess.run(
            ["/usr/local/lib/campus-meals/check-ingress"],
            capture_output=True,
            timeout=2,
        )
        self.assertEqual(checked.returncode, 1, checked.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
