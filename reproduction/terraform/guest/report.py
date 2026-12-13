"""Display only a non-secret result in the disposable VM's own console."""

import hashlib
import json
import subprocess
import time
from http.client import HTTPConnection
from pathlib import Path


def call(path: str, key: str = "") -> tuple[int, dict[str, object]]:
    conn = HTTPConnection("127.0.0.1", 15050, timeout=3)
    try:
        conn.request(
            "POST" if key else "GET",
            path,
            headers={"Idempotency-Key": key} if key else {},
        )
        reply = conn.getresponse()
        return reply.status, json.loads(reply.read())
    finally:
        conn.close()


def verify() -> str:
    if not __debug__:
        raise RuntimeError("An interpreter with assertions is required")
    for attempt in range(20):
        try:
            assert call("/healthz") == (200, {"status": "ok"})
            break
        except OSError:
            if attempt == 19:
                raise
            time.sleep(1)
    before = call("/menu")
    after = (200, {"item": "sample", "stock": 0, "orders": 1})
    assert before in ((200, {"item": "sample", "stock": 1, "orders": 0}), after)
    first = call("/orders", "trial")
    assert first == (200 if before == after else 201, {"request": "trial"})
    assert call("/orders", "trial") == (200, first[1])
    assert call("/orders", "sold-out")[0] == 409
    assert call("/menu") == after
    return f"healthz=200 menu=200 order={first[0]} retry=200 empty=409 stock=0 orders=1"


def main() -> None:
    boot = hashlib.sha256(
        Path("/proc/sys/kernel/random/boot_id").read_bytes()
    ).hexdigest()
    result = subprocess.run(
        ["cloud-init", "status", "--format", "json"], capture_output=True, timeout=15
    )
    ready = result.returncode == 0 and json.loads(result.stdout)["status"] == "done"
    status = "FAIL"
    try:
        detail = verify()
        if ready:
            status = "PASS"
    except Exception as exc:
        detail = type(exc).__name__
    line = (
        f"\nCampus Meals reproduction | {status} | boot {boot[:12]}\n"
        f"cloud-init done={ready} | uptime {Path('/proc/uptime').read_text().split()[0]}s\n"
        f"{detail}\n"
    )
    print(line, flush=True)
    Path("/etc/issue.d").mkdir(exist_ok=True)
    Path("/etc/issue.d/90-reproduction.issue").write_text(line)
    with open("/dev/tty1", "w", encoding="utf-8") as tty:
        tty.write(line)
    if status != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
