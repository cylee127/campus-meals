"""Synthetic state and opt-in, owned networkless MariaDB integration only."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from deploy.maintenance import helper_gate, helper_update
from deploy.maintenance import trial_inventory as trial

NOW = datetime(2026, 12, 10, 12, 0, 30, tzinfo=trial.KST).timestamp()


def identity() -> dict[str, str]:
    return {
        "role": "db-primary",
        "account_id": "11111111-1111-4111-8111-111111111111",
        "zone_id": "22222222-2222-4222-8222-222222222222",
        "network_id": "33333333-3333-4333-8333-333333333333",
        "vm_id": "44444444-4444-4444-8444-444444444444",
        "instance_id": "44444444-4444-4444-8444-444444444444",
        "hostname": "campus-meals-db-primary",
        "ip": "10.42.0.31",
        "bundle_sha256": "a" * 64,
    }


def request(action: str = "create", *, now: float = NOW) -> dict[str, Any]:
    current = datetime.fromtimestamp(now, trial.KST)
    opening = current - timedelta(
        seconds=min(30, current.hour * 3600 + current.minute * 60 + current.second)
    )
    closing = min(
        current + timedelta(hours=1), current.replace(hour=23, minute=59, second=59)
    )
    return {
        "format": 1,
        "action": action,
        "run_id": "trial-fixture-20261210",
        "expected_identity": identity(),
        "service_date": current.date().isoformat(),
        "opens_at": opening.strftime("%H:%M:%S"),
        "closes_at": closing.strftime("%H:%M:%S"),
    }


def result(**changes: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "inventory_id": 55,
        "menu_id": 7,
        "remaining": 1,
        "changed_rows": 1,
        "closes_at": "13:00:30",
        "orders": 0,
        "active_orders": 0,
        "idempotency_requests": 0,
        "order_events": 0,
    }
    value.update(changes)
    return value


@pytest.fixture
def root(tmp_path: Path) -> Path:
    state = tmp_path / helper_gate.STATE.lstrip("/")
    state.mkdir(parents=True, mode=0o700)
    gate = tmp_path / helper_gate.LOCK.lstrip("/")
    gate.write_bytes(b"")
    gate.chmod(0o600)
    return tmp_path


def call(
    root: Path,
    value: dict[str, Any],
    database: Callable[[str], dict[str, Any]],
    *,
    now: float = NOW,
) -> dict[str, Any]:
    return trial.process(value, root, identity, database, now=now)


@pytest.mark.parametrize(
    "field,value",
    [
        ("format", True),
        ("action", "delete"),
        ("run_id", "../escape"),
        ("service_date", "2026-12-09"),
        ("service_date", "2026-02-30"),
        ("opens_at", "24:00:00"),
        ("opens_at", "11:00:00'; DELETE FROM users;--"),
        ("closes_at", "14:00:01"),
        ("closes_at", "11:59:59"),
    ],
)
def test_bad_request_rejected_before_io(root: Path, field: str, value: Any) -> None:
    checked = request()
    checked[field] = value

    def forbidden(_: str) -> dict[str, Any]:
        pytest.fail("No DB action is allowed")

    with pytest.raises(trial.TrialError):
        call(root, checked, forbidden)
    assert not (root / trial.STATE.lstrip("/")).exists()


@pytest.mark.parametrize(
    "extra", ["supply", "remaining", "menu_id", "source_menu_id", "database", "sql"]
)
def test_cannot_widen_stock_scope(root: Path, extra: str) -> None:
    checked = request()
    checked[extra] = 98
    with pytest.raises(trial.TrialError, match="REQUEST_FIELDS"):
        call(root, checked, lambda _: result())


def test_current_kst_date_and_two_hour_boundary() -> None:
    checked = request()
    checked["closes_at"] = "14:00:00"
    trial.validate_request(checked, NOW)
    checked["closes_at"] = "14:00:01"
    with pytest.raises(trial.TrialError, match="WINDOW_LIMIT"):
        trial.validate_request(checked, NOW)
    checked = request()
    with pytest.raises(trial.TrialError, match="DATE_BOUNDARY"):
        trial.validate_request(checked, NOW + 86400)


def test_primary_and_real_manifest_identity_bound(root: Path) -> None:
    checked = request()
    checked["expected_identity"]["bundle_sha256"] = "b" * 64
    with pytest.raises(trial.TrialError, match="ACTUAL_IDENTITY_CHANGED"):
        call(root, checked, lambda _: result())
    checked = request()
    checked["expected_identity"]["role"] = "db-replica"
    with pytest.raises(trial.TrialError, match="IDENTITY_SCOPE"):
        call(root, checked, lambda _: result())


def test_verified_identity_uses_actual_single_argument_observer(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = identity()
    seen: list[Path] = []
    monkeypatch.setattr(
        helper_update, "private_file", lambda *_: json.dumps(expected).encode()
    )
    monkeypatch.setattr(
        helper_update,
        "checked_tree",
        lambda *_: {
            "deploy/remote/guest.py": b"",
            "deploy/remote/core.py": b"",
            "deploy/maintenance/helper_gate.py": b"",
        },
    )

    def observe(actual_root: Path) -> dict[str, Any]:
        seen.append(actual_root)
        return {
            "hostname": expected["hostname"],
            "instance_id": expected["instance_id"],
            "addresses": [expected["ip"]],
            "boot_id": "synthetic-boot",
            "containers": {},
        }

    monkeypatch.setattr(helper_update, "production_observe", observe)
    assert trial.verified_identity(expected, root) == expected
    assert seen == [root]


def test_maintenance_hold_blocks_before_stock_state(root: Path) -> None:
    marker = root / helper_gate.MARKER.lstrip("/")
    marker.write_text("{}")
    marker.chmod(0o600)
    with pytest.raises(helper_gate.MaintenanceError):
        call(root, request(), lambda _: result())
    assert not (root / trial.STATE.lstrip("/")).exists()


def test_create_then_close_is_bound_and_idempotent(root: Path) -> None:
    programs: list[str] = []

    def database(program: str) -> dict[str, Any]:
        programs.append(program)
        if "INSERT INTO campus_meals.daily_inventory" in program:
            return result()
        if "UPDATE campus_meals.daily_inventory" in program:
            return result(
                closes_at="12:10:30", orders=4, idempotency_requests=4, order_events=8
            )
        return result(
            changed_rows=0,
            closes_at="12:10:30",
            orders=4,
            idempotency_requests=4,
            order_events=8,
        )

    made = call(root, request(), database)
    assert made["created"] and made["inventory_id"] == 55
    closed = call(root, request("close"), database, now=NOW + 600)
    assert closed["closed"] and closed["order_history_preserved"]
    repeated = call(root, request("close"), database, now=NOW + 700)
    assert repeated["already_closed"] and repeated["read_only"]
    assert sum("UPDATE campus_meals.daily_inventory" in item for item in programs) == 1
    for program in programs:
        assert "DELETE " not in program and "ON DUPLICATE" not in program
        assert "UPDATE campus_meals.orders" not in program


def test_repeated_create_never_replays_database(root: Path) -> None:
    call(root, request(), lambda _: result())
    with pytest.raises(trial.TrialError, match="PREVIOUS_RUN_STATE"):
        call(root, request(), lambda _: pytest.fail("Must not replay"))


def test_fresh_inspect_does_not_create_state_or_call_database(root: Path) -> None:
    observed = call(
        root, request("inspect"), lambda _: pytest.fail("No uncreated row query")
    )
    assert not observed["created"] and observed["read_only"]
    assert not (root / trial.LOCK.lstrip("/")).exists()
    assert not (root / trial.STATE.lstrip("/")).exists()


def test_close_result_cannot_substitute_another_row(root: Path) -> None:
    call(root, request(), lambda _: result())
    with pytest.raises(trial.TrialError, match="DATABASE_RESPONSE_INVALID"):
        call(
            root,
            request("close"),
            lambda _: result(inventory_id=56, closes_at="12:10:30"),
            now=NOW + 600,
        )


def test_lost_database_response_keeps_intent_and_requires_reconciliation(
    root: Path,
) -> None:
    def failed(_: str) -> dict[str, Any]:
        raise TimeoutError("PRIVATE_DATABASE_ERROR")

    with pytest.raises(TimeoutError):
        call(root, request(), failed)
    with pytest.raises(trial.TrialError, match="CREATION_RECONCILIATION_REQUIRED"):
        call(root, request("inspect"), lambda _: result())
    with pytest.raises(trial.TrialError, match="PREVIOUS_RUN_STATE"):
        call(root, request(), lambda _: result())


def test_close_receipt_failure_is_not_automatically_replayed(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    call(root, request(), lambda _: result())
    original = trial.save

    def fail(root: Path, name: str, value: dict[str, Any]) -> None:
        if name.endswith("/closed.json"):
            raise OSError("PRIVATE_DISK_ERROR")
        original(root, name, value)

    monkeypatch.setattr(trial, "save", fail)
    with pytest.raises(OSError):
        call(
            root,
            request("close"),
            lambda _: result(closes_at="12:10:30"),
            now=NOW + 600,
        )
    with pytest.raises(trial.TrialError, match="CLOSE_RECONCILIATION_REQUIRED"):
        call(
            root,
            request("close"),
            lambda _: pytest.fail("No repeated mutation"),
            now=NOW + 700,
        )


def test_wrong_run_binding_cannot_close_existing_row(root: Path) -> None:
    call(root, request(), lambda _: result())
    changed = request("close")
    changed["closes_at"] = "13:01:00"
    with pytest.raises(trial.TrialError, match="RECORDED_SCOPE_CHANGED"):
        call(root, changed, lambda _: pytest.fail("No DB mutation"))


def test_sql_has_fixed_database_and_guarded_single_insert() -> None:
    program = trial.sql_program(request())
    assert program.count("INSERT INTO ") == 1
    assert "UPDATE " not in program and "DELETE " not in program
    assert "TRIAL_EXISTS" in program and "FOR UPDATE" in program
    assert (
        "DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;"
        in program
    )
    assert "VALUES(v_menu,'2026-12-10',1,1" in program
    assert "campus_meals_bench" not in program


def test_main_redacts_exception_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(time, "time", lambda: NOW)

    # Avoid changing os.name globally on Windows; root rejection is also redacted.
    def failure(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("PRIVATE_CREDENTIAL_AND_SQL")

    monkeypatch.setattr(trial, "process", failure)
    assert trial.main(request()) == 2
    assert "PRIVATE_CREDENTIAL_AND_SQL" not in capsys.readouterr().out


INTEGRATION = os.environ.get("CAMPUS_TRIAL_INTEGRATION") == "1"


@pytest.fixture(scope="module")
def owned_database() -> Iterator[Callable[[str], str]]:
    if not INTEGRATION:
        pytest.skip("Opt in to the owned networkless MariaDB fixture")
    token = uuid4().hex
    name = "campus-trial-fixture-" + token
    label = "campus-meals.trial-inventory-fixture=" + token
    start = subprocess.run(
        [
            "docker",
            "run",
            "--detach",
            "--name",
            name,
            "--label",
            label,
            "--network",
            "none",
            "--tmpfs",
            "/var/lib/mysql",
            "--env",
            "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1",
            "mariadb:11.4.8",
            "--skip-networking",
        ],
        capture_output=True,
        check=True,
        timeout=30,
    )
    identifier = start.stdout.decode().strip()
    assert len(identifier) == 64

    def owned() -> None:
        observed = subprocess.run(
            [
                "docker",
                "inspect",
                "--format",
                '{{index .Config.Labels "campus-meals.trial-inventory-fixture"}}',
                identifier,
            ],
            capture_output=True,
            check=True,
            timeout=10,
        )
        assert observed.stdout.decode().strip() == token

    def query(program: str) -> str:
        owned()
        reply = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                identifier,
                "mariadb",
                "-uroot",
                "--batch",
                "--raw",
                "--skip-column-names",
                "--default-character-set=utf8mb4",
            ],
            input=program.encode(),
            capture_output=True,
            timeout=30,
        )
        if reply.returncode:
            # This client can reach only our labeled, networkless synthetic fixture.
            raise trial.TrialError("FIXTURE_SQL_REJECTED: " + reply.stderr.decode())
        return reply.stdout.decode().strip()

    try:
        for _ in range(100):
            logs = subprocess.run(
                ["docker", "logs", identifier],
                capture_output=True,
                check=True,
                timeout=5,
            )
            ping = subprocess.run(
                [
                    "docker",
                    "exec",
                    identifier,
                    "mariadb-admin",
                    "-uroot",
                    "ping",
                    "--silent",
                ],
                capture_output=True,
                timeout=5,
            )
            if ping.returncode == 0 and b"MariaDB init process done" in (
                logs.stdout + logs.stderr
            ):
                break
            time.sleep(0.2)
        else:
            pytest.fail("Owned MariaDB fixture did not become ready")
        yield query
    finally:
        owned()
        subprocess.run(
            ["docker", "rm", "--force", identifier],
            capture_output=True,
            check=True,
            timeout=20,
        )


@pytest.fixture
def sql(owned_database: Callable[[str], str]) -> Callable[[str], str]:
    schema = (Path(__file__).parents[1] / "app/schema.sql").read_text(encoding="utf-8")
    owned_database(
        "DROP DATABASE IF EXISTS campus_meals; CREATE DATABASE campus_meals CHARACTER SET utf8mb4; USE campus_meals;\n"
        + schema
        + "\nINSERT INTO restaurants(id,name) VALUES(1,"
        + trial.sql_literal(trial.RESTAURANT)
        + ");"
        "INSERT INTO menus(id,restaurant_id,name,price_won,is_available) VALUES(7,1,"
        + trial.sql_literal(trial.MENU)
        + ",6500,1);"
        "INSERT INTO daily_inventory(menu_id,service_date,supply,remaining) VALUES(7,'2000-01-01',10,10);"
        "INSERT INTO users(id,username,password_hash,role) VALUES(1,'fixture-student','synthetic-only','STUDENT');"
    )
    return owned_database


def db_adapter(sql: Callable[[str], str]) -> Callable[[str], dict[str, Any]]:
    def execute(program: str) -> dict[str, Any]:
        value: dict[str, Any] = json.loads(sql(program))
        return value

    return execute


def test_mariadb_create_preserves_old_rows_and_rejects_duplicate(
    sql: Callable[[str], str],
) -> None:
    before = sql("SELECT * FROM campus_meals.daily_inventory ORDER BY id;")
    checked = request(now=time.time())
    made = db_adapter(sql)(trial.sql_program(checked))
    assert all(type(v) is int for k, v in made.items() if k != "closes_at"), made
    trial.check_result(made, create=True)
    assert made["menu_id"] == 7 and made["changed_rows"] == 1
    assert (
        sql(
            "SELECT * FROM campus_meals.daily_inventory WHERE service_date='2000-01-01';"
        )
        == before
    )
    with pytest.raises(trial.TrialError):
        sql(trial.sql_program(checked))
    assert sql("SELECT COUNT(*) FROM campus_meals.daily_inventory;") == "2"
    assert sql("SELECT COUNT(*) FROM campus_meals.orders;") == "0"


def test_mariadb_four_cancelled_orders_survive_close(
    sql: Callable[[str], str], root: Path
) -> None:
    observed = time.time()
    checked = request(now=observed)
    made = call(root, checked, db_adapter(sql), now=observed)
    inventory_id = made["inventory_id"]
    sql(
        "USE campus_meals; "
        + "\n".join(
            f"INSERT INTO orders(id,user_id,inventory_id,quantity,unit_price_won,status) VALUES({n},1,{inventory_id},1,6500,'CANCELLED');"
            f"INSERT INTO idempotency_requests(user_id,request_key,inventory_id,quantity,order_id) VALUES(1,'fixture-{n}',{inventory_id},1,{n});"
            f"INSERT INTO order_events(order_id,status) VALUES({n},'PLACED'),({n},'CANCELLED');"
            for n in range(1, 5)
        )
    )
    before = sql(
        "SELECT * FROM campus_meals.orders ORDER BY id; SELECT * FROM campus_meals.idempotency_requests ORDER BY request_key; SELECT * FROM campus_meals.order_events ORDER BY order_id,status;"
    )
    closed = call(root, {**checked, "action": "close"}, db_adapter(sql), now=observed)
    assert closed["orders"] == 4 and closed["order_events"] == 8
    assert closed["idempotency_requests"] == 4 and closed["remaining"] == 1
    assert closed["changed_rows"] == 1 and closed["all_trial_orders_cancelled"]
    assert (
        sql(
            "SELECT * FROM campus_meals.orders ORDER BY id; SELECT * FROM campus_meals.idempotency_requests ORDER BY request_key; SELECT * FROM campus_meals.order_events ORDER BY order_id,status;"
        )
        == before
    )
    again = call(root, {**checked, "action": "close"}, db_adapter(sql), now=observed)
    assert again["already_closed"] and again["changed_rows"] == 0


def test_mariadb_wrong_menu_and_old_date_are_rejected(
    sql: Callable[[str], str],
) -> None:
    checked = request(now=time.time())
    changed = copy.deepcopy(checked)
    changed["service_date"] = "2000-01-01"
    with pytest.raises(trial.TrialError):
        sql(trial.sql_program(changed))
    sql("UPDATE campus_meals.menus SET is_available=0 WHERE id=7;")
    with pytest.raises(trial.TrialError):
        sql(trial.sql_program(checked))
    assert sql("SELECT COUNT(*) FROM campus_meals.daily_inventory;") == "1"


def test_mariadb_close_preserves_outstanding_order_for_reconciliation(
    sql: Callable[[str], str], root: Path
) -> None:
    observed = time.time()
    checked = request(now=observed)
    made = call(root, checked, db_adapter(sql), now=observed)
    inv = made["inventory_id"]
    sql(
        f"UPDATE campus_meals.daily_inventory SET remaining=0 WHERE id={inv}; INSERT INTO campus_meals.orders(user_id,inventory_id,quantity,unit_price_won,status) VALUES(1,{inv},1,6500,'PLACED');"
    )
    closed = call(root, {**checked, "action": "close"}, db_adapter(sql), now=observed)
    assert closed["active_orders"] == 1 and not closed["all_trial_orders_cancelled"]
    assert sql("SELECT status FROM campus_meals.orders;") == "PLACED"
    assert (
        sql(f"SELECT remaining FROM campus_meals.daily_inventory WHERE id={inv};")
        == "0"
    )
