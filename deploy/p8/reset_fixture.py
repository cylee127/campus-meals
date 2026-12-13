"""Reset only a reviewed local benchmark; failed restores keep traffic blocked."""

import json
import os
import tempfile
from datetime import date
from pathlib import Path
from typing import Any, Protocol

from deploy.p8.conditions import (
    canonical_file,
    digest,
    operation_lock,
    validate_baseline,
)
from deploy.remote.core import RemoteUncertain


class Backend(Protocol):
    # preflight is read-only and is repeated under the maintenance barrier.
    # restore_benchmark authenticates the frozen snapshot digest immediately
    # before its first destructive benchmark-only statement.
    def preflight(self, baseline: dict[str, Any]) -> None: ...
    def block(self) -> None: ...
    def drain(self) -> None: ...
    def assert_idle(self) -> None: ...
    def work_digest(self) -> str: ...
    def restore_benchmark(self, baseline: dict[str, Any]) -> None: ...
    def wait_replica(self) -> None: ...
    def benchmark_digest(self) -> str: ...
    def clear_benchmark_cache(self) -> None: ...
    def verify_benchmark_cache(self) -> None: ...
    def resume(self) -> None: ...


def reset_benchmark(
    backend: Backend,
    baseline: dict[str, Any],
    *,
    profile: str = "benchmark",
    lock_path: Path,
    journal_path: Path,
    today: date | None = None,
) -> dict[str, Any]:
    if profile != "benchmark":
        raise ValueError("Reset is restricted to the benchmark profile.")
    validate_baseline(baseline, today=today)
    baseline = dict(baseline)
    if journal_path.exists() or journal_path.is_symlink():
        raise ValueError("Preserve existing reset journals; choose a new run.")
    journal_path = canonical_file(journal_path)
    record: dict[str, Any] = {
        "format": 1,
        "profile": profile,
        "status": "preflight",
        "events": [],
    }

    def save(event: str) -> None:
        record["events"].append(event)
        path = canonical_file(journal_path)
        descriptor, temporary = tempfile.mkstemp(prefix=".e-reset-", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(record, stream, indent=2, allow_nan=False)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)

    with operation_lock(lock_path):
        if journal_path.exists() or journal_path.is_symlink():
            raise ValueError("Preserve existing reset journals; choose a new run.")
        # Authentication, schema ownership and snapshot checks precede any mutation.
        backend.preflight(dict(baseline))
        save("preflight_verified")
        try:
            backend.block()
            save("traffic_blocked")
            backend.drain()
            backend.assert_idle()
            before = digest(backend.work_digest())
            # Do not cross a business-day boundary while waiting for in-flight work.
            validate_baseline(baseline, today=today)
            save("writers_idle")
            backend.preflight(dict(baseline))
            backend.restore_benchmark(dict(baseline))
            backend.wait_replica()
            if digest(backend.benchmark_digest()) != baseline["ledger_sha256"]:
                raise ValueError("The benchmark did not return to its baseline.")
            if digest(backend.work_digest()) != before:
                raise ValueError("Work data changed during benchmark reset.")
            backend.clear_benchmark_cache()
            backend.verify_benchmark_cache()
            if digest(backend.work_digest()) != before:
                raise ValueError("Work data changed while verifying benchmark caches.")
            validate_baseline(baseline, today=today)
            save("data_and_cache_verified")
            backend.resume()
            record["status"] = "committed"
            save("traffic_resumed")
        except RemoteUncertain:
            record["status"] = "uncertain"
            record["maintenance_confirmed"] = False
            save("operator_reconciliation_required")
            raise
        except BaseException as error:
            # Never continue from a partially imported schema or an unverified cache.
            confirmed = False
            try:
                backend.block()
                # A reload request alone does not prove that old workers have
                # stopped or that the adapter restored its DB write fence.
                backend.drain()
                confirmed = True
            except RemoteUncertain:
                record["status"] = "uncertain"
                record["maintenance_confirmed"] = False
                save("operator_reconciliation_required")
                raise
            except BaseException:
                pass
            record["status"] = "failed_blocked" if confirmed else "failed_unconfirmed"
            record["error_type"] = type(error).__name__
            record["maintenance_confirmed"] = confirmed
            try:
                save("operator_review_required")
            except OSError:
                pass
            raise RuntimeError(
                "Benchmark reset failed; review the journal and maintenance barrier before resuming."
            ) from None
    return record
