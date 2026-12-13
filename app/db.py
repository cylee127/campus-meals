import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pymysql
from flask import current_app, has_app_context
from pymysql.connections import Connection
from pymysql.cursors import DictCursor

from . import order_timing

KST = timezone(timedelta(hours=9), "KST")


def now_kst() -> datetime:
    clock = current_app.config.get("NOW") if has_app_context() else None
    if clock is None:
        return datetime.now(KST)
    value: datetime = clock()
    if value.tzinfo is None:
        return value.replace(tzinfo=KST)
    return value.astimezone(KST)


def _setting(key: str, default: str = "") -> str:
    if has_app_context() and key in current_app.config:
        return str(current_app.config[key])
    return os.environ.get(key, default)


def connect() -> Connection:
    password_file = _setting("DB_PASSWORD_FILE")
    password = (
        Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")
        if password_file
        else _setting("DB_PASSWORD")
    )
    return pymysql.connect(
        host=_setting("DB_HOST", "127.0.0.1"),
        port=int(_setting("DB_PORT", "3306")),
        database=_setting("DB_NAME", "campus_meals"),
        user=_setting("DB_USER", "campus_meals"),
        password=password,
        charset="utf8mb4",
        cursorclass=DictCursor,
        autocommit=False,
        connect_timeout=5,
        init_command="SET time_zone = '+00:00'",
    )


class OrderConnection:
    """One committed authentication connection, owned by a single order view."""

    def __init__(self) -> None:
        self.pending: Connection | None = None

    def take(self) -> Connection | None:
        connection, self.pending = self.pending, None
        return connection

    def close(self) -> None:
        connection = self.take()
        if connection is not None:
            connection.close()


@contextmanager
def transaction(*, order_db: OrderConnection | None = None) -> Iterator[DictCursor]:
    # The acquisition span includes checkout. Physical opens are counted separately.
    with order_timing.phase("connect"):
        candidate = order_db.take() if order_db is not None else None
        connection = candidate if candidate is not None else connect()
        order_timing.acquired(reused=candidate is not None)
    retained = False
    try:
        with connection.cursor(DictCursor) as cursor:
            try:
                yield cursor
                with order_timing.phase("commit"):
                    connection.commit()
            except BaseException:
                with order_timing.phase("rollback"):
                    connection.rollback()
                raise
        # Only a successful commit and cursor close may pass a connection on.
        if order_db is not None and candidate is None:
            order_db.pending = connection
            retained = True
    finally:
        if not retained:
            connection.close()


def init_schema() -> None:
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    with transaction() as cursor:
        for statement in schema.split(";"):
            if statement.strip():
                cursor.execute(statement)
