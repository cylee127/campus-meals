"""Create one reviewed C trial stock row; close only that run's recorded row.

The production entry uses the existing local MariaDB root client inside the
primary container. Credentials and DB error output never leave that guest.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import time
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import UUID

from deploy.maintenance import helper_gate, helper_update

KST = timezone(timedelta(hours=9))
STATE = "/var/lib/campus-meals/remote/trial-inventory"
LOCK = "/var/lib/campus-meals/remote/trial-inventory.flock"
TREE = "/opt/campus-meals/remote"
IDENTITY_PATH = "/etc/campus-meals/remote/identity.json"
SOURCE_MENU_ID = 98  # Public CSV identifier; it is not the live menus.id.
RESTAURANT = "51장국밥"
MENU = "고기만국밥"
IDENTITY_FIELDS = {
    "role",
    "account_id",
    "zone_id",
    "network_id",
    "vm_id",
    "instance_id",
    "hostname",
    "ip",
    "bundle_sha256",
}
RUN = re.compile(r"[a-z0-9][a-z0-9-]{7,63}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
MAX_OUTPUT = 65536


class TrialError(RuntimeError):
    """Fixed public reason codes only."""


def require(value: object, reason: str) -> None:
    if not value:
        raise TrialError(reason)


def clock_seconds(value: object) -> int:
    require(
        isinstance(value, str)
        and re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d", value),
        "WINDOW_FORMAT",
    )
    assert isinstance(value, str)
    hour, minute, second = map(int, value.split(":"))
    return hour * 3600 + minute * 60 + second


def validate_identity(value: object) -> dict[str, Any]:
    require(isinstance(value, dict), "IDENTITY_SHAPE")
    assert isinstance(value, dict)
    require(
        set(value) == IDENTITY_FIELDS
        and all(isinstance(v, str) and v for v in value.values()),
        "IDENTITY_SHAPE",
    )
    require(
        value["role"] == "db-primary"
        and value["hostname"] == "campus-meals-db-primary"
        and HEX.fullmatch(value["bundle_sha256"]),
        "IDENTITY_SCOPE",
    )
    try:
        for key in ("account_id", "zone_id", "network_id", "vm_id", "instance_id"):
            require(str(UUID(value[key])) == value[key], "IDENTITY_UUID")
        address = ipaddress.IPv4Address(value["ip"])
        require(
            any(
                address in ipaddress.IPv4Network(network)
                for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            ),
            "IDENTITY_ADDRESS",
        )
    except (ValueError, TypeError):
        raise TrialError("IDENTITY_VALUE") from None
    return value


def validate_request(value: object, now: float) -> dict[str, Any]:
    require(isinstance(value, dict), "REQUEST_SHAPE")
    assert isinstance(value, dict)
    require(
        set(value)
        == {
            "format",
            "action",
            "run_id",
            "expected_identity",
            "service_date",
            "opens_at",
            "closes_at",
        },
        "REQUEST_FIELDS",
    )
    require(type(value["format"]) is int and value["format"] == 1, "REQUEST_FORMAT")
    require(value["action"] in {"create", "close", "inspect"}, "REQUEST_ACTION")
    require(
        isinstance(value["run_id"], str) and RUN.fullmatch(value["run_id"]),
        "REQUEST_RUN",
    )
    validate_identity(value["expected_identity"])
    require(type(now) in (int, float) and math.isfinite(now), "CLOCK_INVALID")
    day = value["service_date"]
    require(
        isinstance(day, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", day), "DATE_FORMAT"
    )
    try:
        date.fromisoformat(day)
    except ValueError:
        raise TrialError("DATE_FORMAT") from None
    opening, closing = (
        clock_seconds(value["opens_at"]),
        clock_seconds(value["closes_at"]),
    )
    require(0 < closing - opening <= 7200, "WINDOW_LIMIT")
    observed = datetime.fromtimestamp(now, KST)
    if value["action"] == "create":
        require(day == observed.date().isoformat(), "DATE_BOUNDARY")
        elapsed = observed.hour * 3600 + observed.minute * 60 + observed.second
        require(opening <= elapsed < closing, "OUTSIDE_WINDOW")
    return value


def binding(request: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in request.items() if key != "action"}


def verified_identity(
    expected: dict[str, Any], root: Path = Path("/")
) -> dict[str, Any]:
    installed = helper_update.json_object(
        helper_update.private_file(root, IDENTITY_PATH)
    )
    require(installed == expected, "INSTALLED_IDENTITY_CHANGED")
    files = helper_update.checked_tree(root, TREE, expected["bundle_sha256"])
    require(
        {
            "deploy/remote/guest.py",
            "deploy/remote/core.py",
            "deploy/maintenance/helper_gate.py",
        }
        <= files.keys(),
        "BUNDLE_MEMBERS",
    )
    helper_update.verify_observation(helper_update.production_observe(root), expected)
    return dict(installed)


def encoded(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()


def save(root: Path, name: str, value: dict[str, Any]) -> None:
    path = helper_gate.location(root, name)
    descriptor = os.open(
        path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())
    helper_gate.sync_directory(path.parent)


def read(root: Path, name: str) -> dict[str, Any]:
    raw = helper_update.private_file(root, name)
    require(len(raw) <= MAX_OUTPUT, "STATE_TOO_LARGE")
    return helper_update.json_object(raw)


def sql_literal(value: str) -> str:
    """Only fixed source names use a hex literal; requests are separately typed."""
    return "CONVERT(0x" + value.encode().hex() + " USING utf8mb4)"


def sql_program(
    request: dict[str, Any],
    *,
    record: dict[str, Any] | None = None,
    close_at: str | None = None,
) -> str:
    """One anonymous MariaDB block; every error rolls the transaction back."""
    day, opening, closing = (
        request[key] for key in ("service_date", "opens_at", "closes_at")
    )
    # Revalidate syntax without requiring a create request to still be in its window.
    validate_request({**request, "action": "inspect"}, time.time())
    create = request["action"] == "create"
    if not create:
        require(isinstance(record, dict), "CREATED_RECORD_REQUIRED")
        assert record is not None
        require(
            all(
                type(record.get(key)) is int and record[key] > 0
                for key in ("inventory_id", "menu_id")
            ),
            "CREATED_RECORD_INVALID",
        )
    if close_at is not None:
        require(request["action"] == "close", "CLOSE_ACTION_REQUIRED")
        require(
            clock_seconds(opening) < clock_seconds(close_at) <= clock_seconds(closing),
            "CLOSE_WINDOW_INVALID",
        )
    statements = [
        "IF DATABASE()<>'campus_meals' OR @@read_only<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_DATABASE'; END IF;",
        "SELECT COUNT(*) INTO v_count FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='campus_meals' AND EVENT_OBJECT_TABLE='daily_inventory';",
        "IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_TRIGGERS'; END IF;",
        "SELECT COUNT(*) INTO v_count FROM campus_meals.menus m JOIN campus_meals.restaurants r ON r.id=m.restaurant_id "
        f"WHERE BINARY r.name=BINARY {sql_literal(RESTAURANT)} AND BINARY m.name=BINARY {sql_literal(MENU)};",
        "IF v_count<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_MENU'; END IF;",
        "SELECT m.id,m.is_available INTO v_menu,v_available FROM campus_meals.menus m JOIN campus_meals.restaurants r ON r.id=m.restaurant_id "
        f"WHERE BINARY r.name=BINARY {sql_literal(RESTAURANT)} AND BINARY m.name=BINARY {sql_literal(MENU)} FOR UPDATE;",
    ]
    if create:
        statements += [
            "IF v_available<>1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_UNAVAILABLE'; END IF;",
            "SET v_now=UTC_TIMESTAMP(6)+INTERVAL 9 HOUR;",
            f"IF DATE(v_now)<>'{day}' OR TIME(v_now)<'{opening}' OR TIME(v_now)>='{closing}' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_DATE_WINDOW'; END IF;",
            f"SELECT COUNT(*) INTO v_count FROM campus_meals.daily_inventory WHERE menu_id=v_menu AND service_date='{day}';",
            "IF v_count<>0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_EXISTS'; END IF;",
            "SELECT COUNT(*) INTO v_before FROM campus_meals.daily_inventory;",
            "INSERT INTO campus_meals.daily_inventory(menu_id,service_date,supply,remaining,opens_at,closes_at) "
            f"VALUES(v_menu,'{day}',1,1,'{opening}','{closing}');",
            "SET v_changed=ROW_COUNT(); SET v_id=LAST_INSERT_ID();",
            "SELECT COUNT(*) INTO v_count FROM campus_meals.daily_inventory;",
            "IF v_changed<>1 OR v_count<>v_before+1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_INSERT_COUNT'; END IF;",
            "SET v_remaining=1;",
            f"SET v_close='{closing}';",
        ]
    else:
        assert record is not None
        expected_close = record.get("closed_at", closing)
        clock_seconds(expected_close)
        statements += [
            f"IF v_menu<>{record['menu_id']} THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_MENU_CHANGED'; END IF;",
            "SELECT id,menu_id,service_date,supply,remaining,opens_at,closes_at "
            "INTO v_id,v_row_menu,v_day,v_supply,v_remaining,v_open,v_close "
            f"FROM campus_meals.daily_inventory WHERE id={record['inventory_id']} FOR UPDATE;",
            f"IF v_id IS NULL OR v_row_menu<>v_menu OR v_day<>'{day}' OR v_supply<>1 OR v_remaining>1 OR v_open<>'{opening}' OR v_close<>'{expected_close}' THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_ROW_CHANGED'; END IF;",
            "SELECT COUNT(*),COALESCE(SUM(status<>'CANCELLED'),0),COALESCE(SUM(CASE WHEN status<>'CANCELLED' THEN quantity ELSE 0 END),0) INTO v_orders,v_active,v_sold FROM campus_meals.orders WHERE inventory_id=v_id;",
            "IF v_remaining+v_sold<>v_supply THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_LEDGER'; END IF;",
            "SELECT COUNT(*) INTO v_keys FROM campus_meals.idempotency_requests WHERE inventory_id=v_id;",
            "SELECT COUNT(*) INTO v_events FROM campus_meals.order_events e JOIN campus_meals.orders o ON o.id=e.order_id WHERE o.inventory_id=v_id;",
        ]
        if close_at is not None:
            statements += [
                f"IF '{close_at}'>v_close THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='TRIAL_CANNOT_EXTEND'; END IF;",
                f"UPDATE campus_meals.daily_inventory SET closes_at='{close_at}' WHERE id=v_id AND closes_at>'{close_at}';",
                "SET v_changed=ROW_COUNT();",
                f"SET v_close='{close_at}';",
            ]
    statements += [
        "COMMIT;",
        "SELECT JSON_OBJECT('inventory_id',CAST(v_id AS UNSIGNED),'menu_id',CAST(v_menu AS UNSIGNED),'remaining',CAST(v_remaining AS UNSIGNED),"
        "'changed_rows',CAST(v_changed AS UNSIGNED),'closes_at',CAST(v_close AS CHAR),'orders',CAST(v_orders AS UNSIGNED),"
        "'active_orders',CAST(v_active AS UNSIGNED),'idempotency_requests',CAST(v_keys AS UNSIGNED),'order_events',CAST(v_events AS UNSIGNED));",
    ]
    declarations = """
DECLARE v_menu BIGINT UNSIGNED DEFAULT NULL;
DECLARE v_id BIGINT UNSIGNED DEFAULT NULL;
DECLARE v_row_menu BIGINT UNSIGNED DEFAULT NULL;
DECLARE v_count BIGINT UNSIGNED DEFAULT 0;
DECLARE v_before BIGINT UNSIGNED DEFAULT 0;
DECLARE v_changed INT DEFAULT 0;
DECLARE v_available INT DEFAULT 0;
DECLARE v_supply INT DEFAULT 0;
DECLARE v_remaining INT DEFAULT 0;
DECLARE v_orders BIGINT UNSIGNED DEFAULT 0;
DECLARE v_active BIGINT UNSIGNED DEFAULT 0;
DECLARE v_sold BIGINT UNSIGNED DEFAULT 0;
DECLARE v_keys BIGINT UNSIGNED DEFAULT 0;
DECLARE v_events BIGINT UNSIGNED DEFAULT 0;
DECLARE v_day DATE;
DECLARE v_open TIME;
DECLARE v_close TIME;
DECLARE v_now DATETIME(6);
DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN ROLLBACK; RESIGNAL; END;
START TRANSACTION;
"""
    return (
        "USE campus_meals;\nDELIMITER //\nBEGIN NOT ATOMIC\n"
        + declarations
        + "\n".join(statements)
        + "\nEND//\nDELIMITER ;\n"
    )


def production_database(program: str) -> dict[str, Any]:
    require(os.name == "posix" and os.geteuid() == 0, "GUEST_ROOT_REQUIRED")
    result = subprocess.run(
        [
            "docker",
            "--host",
            "unix:///var/run/docker.sock",
            "exec",
            "-i",
            "campus-meals-primary",
            "sh",
            "-c",
            'export MYSQL_PWD="$(cat /run/secrets/primary-root)"; '
            "exec mariadb -uroot --default-character-set=utf8mb4 --batch --raw --skip-column-names",
        ],
        input=program.encode(),
        capture_output=True,
        timeout=40,
        env={
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        },
        check=False,
    )
    require(result.returncode == 0, "DATABASE_ACTION_UNCONFIRMED")
    require(len(result.stdout) <= MAX_OUTPUT, "DATABASE_RESPONSE_INVALID")
    return helper_update.json_object(result.stdout)


def check_result(value: dict[str, Any], *, create: bool = False) -> None:
    require(
        set(value)
        == {
            "inventory_id",
            "menu_id",
            "remaining",
            "changed_rows",
            "closes_at",
            "orders",
            "active_orders",
            "idempotency_requests",
            "order_events",
        },
        "DATABASE_RESPONSE_INVALID",
    )
    require(
        all(
            type(value[key]) is int and value[key] >= 0
            for key in value
            if key != "closes_at"
        ),
        "DATABASE_RESPONSE_INVALID",
    )
    require(
        value["inventory_id"] > 0
        and value["menu_id"] > 0
        and value["remaining"] in (0, 1),
        "DATABASE_RESPONSE_INVALID",
    )
    require(value["changed_rows"] in (0, 1), "DATABASE_RESPONSE_INVALID")
    if create:
        require(
            value["changed_rows"] == 1
            and value["remaining"] == 1
            and value["orders"]
            == value["active_orders"]
            == value["idempotency_requests"]
            == value["order_events"]
            == 0,
            "DATABASE_RESPONSE_INVALID",
        )
    clock_seconds(value["closes_at"])


def receipt(
    request: dict[str, Any], result: dict[str, Any] | None, **fields: Any
) -> dict[str, Any]:
    output: dict[str, Any] = {
        "status": "PASS",
        "action": request["action"],
        "run_id": request["run_id"],
        "role": "db-primary",
        "service_date": request["service_date"],
        "source_menu_id": SOURCE_MENU_ID,
        "restaurant": RESTAURANT,
        "menu": MENU,
        "supply": 1,
        "opens_at": request["opens_at"],
        "sensitive_values_exported": False,
        "other_table_writes": 0,
        "order_or_session_writes": 0,
        **fields,
    }
    if result is not None:
        output.update(result)
        output["within_reviewed_order_limit"] = result["orders"] <= 4
        output["all_trial_orders_cancelled"] = result["active_orders"] == 0
    return output


def check_bound_result(
    value: dict[str, Any], record: dict[str, Any], expected_close: str
) -> None:
    check_result(value)
    require(
        value["inventory_id"] == record["inventory_id"]
        and value["menu_id"] == record["menu_id"]
        and value["closes_at"] == expected_close,
        "DATABASE_RESPONSE_INVALID",
    )


def process(
    request: dict[str, Any],
    root: Path,
    loader: Callable[[], dict[str, Any]],
    database: Callable[[str], dict[str, Any]],
    *,
    now: float | None = None,
) -> dict[str, Any]:
    observed = time.time() if now is None else now
    request = validate_request(request, observed)
    folder = STATE + "/" + request["run_id"]
    with helper_gate.shared(root):
        require(loader() == request["expected_identity"], "ACTUAL_IDENTITY_CHANGED")
        lock = helper_gate.location(root, LOCK)
        if request["action"] == "inspect" and not lock.exists():
            require(
                not helper_gate.location(root, folder).exists(),
                "CREATION_RECONCILIATION_REQUIRED",
            )
            return receipt(request, None, created=False, read_only=True)
        with helper_gate.file_lock(
            lock,
            shared=False,
            create=request["action"] != "inspect",
        ):
            return _process_locked(request, root, folder, database, observed)


def _process_locked(
    request: dict[str, Any],
    root: Path,
    folder: str,
    database: Callable[[str], dict[str, Any]],
    now: float,
) -> dict[str, Any]:
    action = request["action"]
    work = helper_gate.location(root, folder)
    if action == "create":
        require(not work.exists(), "PREVIOUS_RUN_STATE")
        parent = helper_gate.location(root, STATE)
        parent.mkdir(mode=0o700, exist_ok=True)
        work.mkdir(mode=0o700, exist_ok=False)
        save(
            root,
            folder + "/intent.json",
            {"binding": binding(request), "created_epoch": now},
        )
        result = database(sql_program(request))
        check_result(result, create=True)
        require(
            result["closes_at"] == request["closes_at"], "DATABASE_RESPONSE_INVALID"
        )
        save(
            root,
            folder + "/created.json",
            {"binding": binding(request), "result": result},
        )
        return receipt(request, result, created=True, old_rows_preserved=True)
    if not work.exists():
        require(action == "inspect", "CREATED_RECORD_REQUIRED")
        return receipt(request, None, created=False, read_only=True)
    require(
        helper_gate.location(root, folder + "/created.json").exists(),
        "CREATION_RECONCILIATION_REQUIRED",
    )
    saved = read(root, folder + "/created.json")
    require(
        set(saved) == {"binding", "result"} and saved["binding"] == binding(request),
        "RECORDED_SCOPE_CHANGED",
    )
    check_result(saved["result"], create=True)
    record = saved["result"]
    closed_path = helper_gate.location(root, folder + "/closed.json")
    if closed_path.exists():
        closed = read(root, folder + "/closed.json")
        require(
            set(closed) == {"binding", "closed_at"}
            and closed["binding"] == binding(request),
            "RECORDED_SCOPE_CHANGED",
        )
        record = {**record, "closed_at": closed["closed_at"]}
        result = database(sql_program({**request, "action": "inspect"}, record=record))
        check_bound_result(result, record, closed["closed_at"])
        require(result["changed_rows"] == 0, "DATABASE_RESPONSE_INVALID")
        return receipt(request, result, already_closed=True, read_only=True)
    if action == "inspect":
        result = database(sql_program(request, record=record))
        check_bound_result(result, record, request["closes_at"])
        require(result["changed_rows"] == 0, "DATABASE_RESPONSE_INVALID")
        return receipt(
            request,
            result,
            created=True,
            read_only=True,
            close_pending=helper_gate.location(
                root, folder + "/close-intent.json"
            ).exists(),
        )
    require(
        not helper_gate.location(root, folder + "/close-intent.json").exists(),
        "CLOSE_RECONCILIATION_REQUIRED",
    )
    observed = datetime.fromtimestamp(now, KST)
    require(observed.date().isoformat() >= request["service_date"], "DATE_BOUNDARY")
    close_at = request["closes_at"]
    if observed.date().isoformat() == request["service_date"]:
        close_at = min(close_at, observed.strftime("%H:%M:%S"))
    require(
        clock_seconds(close_at) > clock_seconds(request["opens_at"]), "CLOSE_TOO_EARLY"
    )
    save(
        root,
        folder + "/close-intent.json",
        {"binding": binding(request), "closed_at": close_at},
    )
    result = database(sql_program(request, record=record, close_at=close_at))
    check_bound_result(result, record, close_at)
    save(
        root,
        folder + "/closed.json",
        {"binding": binding(request), "closed_at": close_at},
    )
    return receipt(
        request, result, created=False, closed=True, order_history_preserved=True
    )


def main(request: object = None) -> int:
    try:
        require(os.name == "posix" and os.geteuid() == 0, "GUEST_ROOT_REQUIRED")
        if request is None:
            raw = sys.stdin.buffer.read(MAX_OUTPUT + 1)
            require(len(raw) <= MAX_OUTPUT, "REQUEST_TOO_LARGE")
            request = helper_update.json_object(raw)
        checked = validate_request(request, time.time())
        result = process(
            checked,
            Path("/"),
            lambda: verified_identity(checked["expected_identity"]),
            production_database,
        )
    except Exception as error:
        result = {
            "status": "STOPPED",
            "reason": str(error)
            if isinstance(error, TrialError)
            else "PRIVATE_DETAILS_WITHHELD",
            "reconciliation_required": True,
            "automatic_retry": False,
            "sensitive_values_exported": False,
        }
    result["observed_utc"] = datetime.now(UTC).isoformat()
    print(json.dumps(result, sort_keys=True, ensure_ascii=False, allow_nan=False))
    return 0 if result["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main(globals().get("REQUEST")))
