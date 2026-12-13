"""Seed privileges preserve original grants even after partial SQL failures."""

import copy
import json
import subprocess
from dataclasses import asdict, replace
from typing import Any

import pytest

from deploy.p7.replica_seed_grants import (
    REQUIRED,
    TABLES,
    GrantError,
    GrantLifecycle,
    LinuxSeedAdapter,
    SeedContract,
    change_sql,
    decode_privileges,
    parse_grants,
    validate_primary_preflight,
)

PEER = "10.42.0.21"
CONTRACT = SeedContract(
    "align-20261206T050000Z",
    "11111111-1111-4111-8111-111111111111",
    "a" * 64,
    PEER,
    2000,
)
ACCOUNT = f"`campus_seed`@`{PEER}`"
HASH = "*" + "A" * 40
USAGE = f"GRANT USAGE ON *.* TO {ACCOUNT} IDENTIFIED BY PASSWORD '{HASH}'"


class MemoryStore:
    def __init__(self) -> None:
        self.state: dict[str, Any] | None = None
        self.history: list[dict[str, Any]] = []

    def load(self) -> dict[str, Any] | None:
        return copy.deepcopy(self.state)

    def save(self, state: dict[str, Any]) -> None:
        self.state = copy.deepcopy(state)
        self.history.append(copy.deepcopy(state))


class FakeAdapter:
    def __init__(
        self, store: MemoryStore, original: frozenset[tuple[str, str]]
    ) -> None:
        self.store, self.current = store, original
        self.commands: list[str] = []
        self.fail_after: int | None = None
        self.identities = 0
        self.preflights = 0

    def identity(self, contract: SeedContract) -> None:
        self.identities += 1
        assert contract == CONTRACT

    def grants(self, contract: SeedContract) -> frozenset[tuple[str, str]]:
        return self.current

    def preflight(self, contract: SeedContract) -> None:
        self.preflights += 1

    def change(self, sql: str) -> None:
        assert self.store.state is not None
        assert self.store.state["phase"] in {"grant_pending", "restore_pending"}
        assert sql.startswith("SET SESSION sql_log_bin=0;\n")
        self.commands.append(sql)
        for index, line in enumerate(sql.splitlines()[1:]):
            if self.fail_after == index:
                raise GrantError("Synthetic command failure")
            verb, rest = line.split(" ", 1)
            privilege, target = rest.split(" ON ", 1)
            scope = target.split(" TO " if verb == "GRANT" else " FROM ")[0]
            item = ("*" if scope == "*.*" else scope[1:-3], privilege)
            self.current = (
                self.current | {item} if verb == "GRANT" else self.current - {item}
            )


def lifecycle(
    original: frozenset[tuple[str, str]] = frozenset(),
) -> tuple[GrantLifecycle, FakeAdapter, MemoryStore]:
    store = MemoryStore()
    adapter = FakeAdapter(store, original)
    return GrantLifecycle(adapter, store), adapter, store


def test_parse_discards_authentication_and_preserves_partial_permissions() -> None:
    raw = "\n".join(
        [
            USAGE,
            f"GRANT SELECT, TRIGGER ON `campus\\_meals`.* TO {ACCOUNT}",
            f"GRANT SELECT ON `campus\\_meals\\_bench`.* TO {ACCOUNT}",
        ]
    )
    parsed = parse_grants(raw, PEER)
    assert parsed == {
        (r"campus\_meals", "SELECT"),
        (r"campus\_meals", "TRIGGER"),
        (r"campus\_meals\_bench", "SELECT"),
    }
    assert HASH not in repr(parsed)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        USAGE + " WITH GRANT OPTION",
        USAGE.replace(PEER, "%"),
        USAGE.replace("campus_seed", "root"),
        USAGE.replace("USAGE", "ALL PRIVILEGES"),
        USAGE.replace("USAGE", "SUPER"),
        USAGE.replace("USAGE", "REPLICATION SLAVE"),
        USAGE + f"\nGRANT SELECT ON `campus_meals`.* TO {ACCOUNT}",
        USAGE + f"\nGRANT SELECT ON `other`.* TO {ACCOUNT}",
        USAGE + f"\nGRANT UPDATE ON `campus\\_meals`.* TO {ACCOUNT}",
        USAGE + f"\nGRANT SELECT ON `campus\\_meals`.`users` TO {ACCOUNT}",
        USAGE + f"\nGRANT `operator` TO {ACCOUNT}",
        USAGE + f"\nGRANT PROXY ON 'root'@'%' TO {ACCOUNT}",
        USAGE + "\n" + USAGE,
        USAGE.replace("USAGE", "RELOAD, RELOAD"),
        USAGE + "\n\n",
        f"GRANT SELECT ON `campus\\_meals`.* TO {ACCOUNT}",
        USAGE.replace(f"IDENTIFIED BY PASSWORD '{HASH}'", "IDENTIFIED VIA unix_socket"),
    ],
)
def test_rejects_broad_or_unknown_grants_without_private_text(raw: str) -> None:
    with pytest.raises(GrantError) as error:
        parse_grants(raw, PEER)
    assert HASH not in str(error.value)
    assert raw != str(error.value)


@pytest.mark.parametrize(
    "original",
    [
        frozenset(),
        frozenset({("*", "RELOAD")}),
        frozenset({(r"campus\_meals", "SELECT")}),
        REQUIRED,
    ],
)
def test_prepare_restore_preserves_original_exactly(
    original: frozenset[tuple[str, str]],
) -> None:
    manager, adapter, store = lifecycle(original)
    manager.prepare(CONTRACT, now=1000)
    assert adapter.current == REQUIRED
    assert store.state is not None and store.state["phase"] == "granted"
    manager.restore(CONTRACT)
    assert adapter.current == original
    assert store.state is not None and store.state["phase"] == "restored"
    assert "REVOKE ALL" not in "\n".join(adapter.commands)
    assert "PASSWORD" not in json.dumps(store.state)
    before = len(adapter.commands)
    manager.restore(CONTRACT)
    assert len(adapter.commands) == before
    assert adapter.preflights == 1


@pytest.mark.parametrize("completed", range(8))
def test_partial_grants_can_always_restore_only_our_additions(completed: int) -> None:
    original = frozenset({(r"campus\_meals", "SELECT")})
    manager, adapter, store = lifecycle(original)
    adapter.fail_after = completed
    if completed < len(REQUIRED - original):
        with pytest.raises(GrantError):
            manager.prepare(CONTRACT, now=1000)
        assert store.state is not None and store.state["phase"] == "grant_pending"
    else:
        manager.prepare(CONTRACT, now=1000)
    adapter.fail_after = None
    manager.restore(CONTRACT)
    assert adapter.current == original


def test_partial_revoke_is_retryable_and_preserves_original() -> None:
    original = frozenset({("*", "RELOAD")})
    manager, adapter, store = lifecycle(original)
    manager.prepare(CONTRACT, now=1000)
    adapter.fail_after = 3
    with pytest.raises(GrantError):
        manager.restore(CONTRACT)
    assert store.state is not None and store.state["phase"] == "restore_pending"
    adapter.fail_after = None
    manager.restore(CONTRACT)
    assert adapter.current == original


def test_grant_refuses_reexecution_with_existing_journal() -> None:
    manager, adapter, _ = lifecycle()
    manager.prepare(CONTRACT, now=1000)
    commands = len(adapter.commands)
    with pytest.raises(GrantError):
        manager.prepare(CONTRACT, now=1000)
    assert len(adapter.commands) == commands


@pytest.mark.parametrize("now", [2000, 2001, 0])
def test_expired_or_overlong_approval_is_noop(now: float) -> None:
    manager, adapter, store = lifecycle()
    with pytest.raises(GrantError):
        manager.prepare(CONTRACT, now=now)
    assert not adapter.commands and store.state is None


@pytest.mark.parametrize("missing_original", [False, True])
def test_unrelated_drift_blocks_restore(missing_original: bool) -> None:
    original = frozenset({("*", "RELOAD")})
    manager, adapter, _ = lifecycle(original)
    manager.prepare(CONTRACT, now=1000)
    adapter.current = (
        adapter.current - original
        if missing_original
        else adapter.current | {("*", "SUPER")}
    )
    commands = len(adapter.commands)
    with pytest.raises(GrantError):
        manager.restore(CONTRACT)
    assert len(adapter.commands) == commands


def test_tampered_journal_is_not_trusted() -> None:
    manager, adapter, store = lifecycle()
    manager.prepare(CONTRACT, now=1000)
    assert store.state is not None
    store.state["added"] = []
    commands = len(adapter.commands)
    with pytest.raises(GrantError):
        manager.restore(CONTRACT)
    assert len(adapter.commands) == commands


@pytest.mark.parametrize(
    "value",
    [
        None,
        {},
        [["*", "SUPER"]],
        [["*", "RELOAD"], ["*", "RELOAD"]],
        [["*", 1]],
        ["RELOAD"],
    ],
)
def test_invalid_privilege_journal(value: Any) -> None:
    with pytest.raises(GrantError):
        decode_privileges(value)


@pytest.mark.parametrize(
    "field,value",
    [
        ("run_id", "../../other"),
        ("instance_id", "other"),
        ("container_id", "campus-meals-primary"),
        ("replica_host", "127.0.0.1"),
        ("replica_host", "8.8.8.8"),
        ("replica_host", "10.0.0.%"),
        ("replica_host", "0.0.0.0"),
        ("replica_host", "169.254.1.1"),
        ("replica_host", "240.0.0.1"),
        ("replica_host", 123),
        ("run_id", None),
        ("expires_at", True),
    ],
)
def test_contract_refuses_unreviewed_identity(field: str, value: Any) -> None:
    data = asdict(CONTRACT)
    data[field] = value
    with pytest.raises(GrantError):
        SeedContract(**data).validate()


def test_sql_preserves_literal_underscores_and_never_changes_authentication() -> None:
    sql = change_sql("GRANT", REQUIRED, PEER)
    assert "`campus\\_meals`.*" in sql
    assert "`campus\\_meals\\_bench`.*" in sql
    assert not any(
        word in sql for word in ("CREATE", "PASSWORD", "FLUSH", "REVOKE ALL")
    )
    with pytest.raises(GrantError):
        change_sql("DROP", REQUIRED, PEER)


@pytest.mark.parametrize("failure", ["exit", "timeout", "oserror"])
def test_guest_command_errors_never_expose_output_or_credentials(failure: str) -> None:
    calls: list[list[str]] = []

    def runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        assert kwargs["env"].get("DOCKER_HOST") is None
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args, 30, output=HASH, stderr=HASH)
        if failure == "oserror":
            raise OSError(HASH)
        return subprocess.CompletedProcess(args, 1, HASH, HASH)

    with pytest.raises(GrantError) as error:
        LinuxSeedAdapter(runner).sql("SHOW GRANTS FOR 'campus_seed'@'10.42.0.21';")
    assert HASH not in str(error.value)
    assert HASH not in repr(calls)
    assert calls[0][:3] == ["docker", "--host", "unix:///var/run/docker.sock"]


def test_guest_identity_rejects_workstation_before_docker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("deploy.p7.replica_seed_grants.sys.platform", "win32")

    def forbidden(*args: Any, **kwargs: Any) -> None:
        pytest.fail("Workstation must not execute Docker for this guest helper")

    with pytest.raises(GrantError):
        LinuxSeedAdapter(forbidden).identity(replace(CONTRACT))


def primary_metadata() -> str:
    return (
        "\n".join(
            [
                f"TABLE\t{database}\t{table}\tBASE TABLE\tInnoDB"
                for database in ("campus_meals", "campus_meals_bench")
                for table in TABLES
            ]
            + ["TRIGGERS\t0", "ROUTINES\t0", "EVENTS\t0", "TRANSACTIONS\t0"]
        )
        + "\n"
    )


def test_root_schema_preflight_accepts_only_exact_reviewed_innodb_tables() -> None:
    validate_primary_preflight(primary_metadata())


@pytest.mark.parametrize(
    "changed",
    [
        "missing",
        "extra",
        "view",
        "engine",
        "triggers",
        "routines",
        "events",
        "transactions",
    ],
)
def test_root_schema_preflight_rejects_unreviewed_objects_or_writers(
    changed: str,
) -> None:
    raw = primary_metadata()
    if changed == "missing":
        raw = "\n".join(raw.splitlines()[1:])
    elif changed == "extra":
        raw += "TABLE\tcampus_meals\tunreviewed\tBASE TABLE\tInnoDB\n"
    elif changed == "view":
        raw = raw.replace("BASE TABLE", "VIEW", 1)
    elif changed == "engine":
        raw = raw.replace("InnoDB", "MyISAM", 1)
    else:
        raw = raw.replace(changed.upper() + "\t0", changed.upper() + "\t1")
    with pytest.raises(GrantError):
        validate_primary_preflight(raw)


def test_failed_primary_preflight_does_not_grant_or_save(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, adapter, store = lifecycle()

    def reject(contract: SeedContract) -> None:
        raise GrantError("Synthetic preflight failure")

    monkeypatch.setattr(adapter, "preflight", reject)
    with pytest.raises(GrantError):
        manager.prepare(CONTRACT, now=1000)
    assert not adapter.commands and store.state is None
