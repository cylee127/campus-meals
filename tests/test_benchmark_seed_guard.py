from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from scenarios import seed_benchmark


class Cursor:
    def __init__(self, database: str, tables: set[str], populated: bool) -> None:
        self.database, self.tables, self.populated = database, tables, populated
        self.sql: list[str] = []

    def execute(self, sql: str) -> None:
        assert sql.startswith("SELECT"), "Preflight must be read-only"
        self.sql.append(sql)

    def fetchone(self) -> dict[str, Any]:
        if "DATABASE() AS db" in self.sql[-1]:
            return {"db": self.database}
        return {"present": int(self.populated)}

    def fetchall(self) -> list[dict[str, Any]]:
        return [{"name": table} for table in self.tables]


@pytest.mark.parametrize(
    "case", ["wrong_database", "partial_schema", "existing_rows", "missing_schema"]
)
def test_seed_is_not_called_before_bad_target_is_rejected(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    cursor = Cursor(
        "campus_meals" if case == "wrong_database" else "campus_meals_bench",
        {"users"}
        if case == "partial_schema"
        else set()
        if case == "missing_schema"
        else set(seed_benchmark.TABLES),
        case == "existing_rows",
    )

    @contextmanager
    def transaction() -> Iterator[Cursor]:
        yield cursor

    def forbidden_seed(*args: Any, **kwargs: Any) -> None:
        pytest.fail("seed() mutated an unverified or nonempty target")

    monkeypatch.setenv("DB_NAME", "campus_meals_bench")
    monkeypatch.setattr(seed_benchmark, "transaction", transaction)
    monkeypatch.setattr(seed_benchmark, "seed", forbidden_seed)
    with pytest.raises(ValueError):
        seed_benchmark.prepare("synthetic-only", existing_schema=True)


@pytest.mark.parametrize("existing_schema", [False, True])
def test_empty_target_passes_read_only_preflight(
    monkeypatch: pytest.MonkeyPatch, existing_schema: bool
) -> None:
    cursor = Cursor(
        "campus_meals_bench",
        set(seed_benchmark.TABLES) if existing_schema else set(),
        False,
    )

    @contextmanager
    def transaction() -> Iterator[Cursor]:
        yield cursor

    monkeypatch.setattr(seed_benchmark, "transaction", transaction)
    seed_benchmark.verify_empty_target(existing_schema=existing_schema)
    assert all(sql.startswith("SELECT") for sql in cursor.sql)
