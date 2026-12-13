"""Parse the preserved menu snapshot and validate the five operating food counters."""

import csv
import json
from dataclasses import dataclass
from datetime import date
from functools import cache
from pathlib import Path
from typing import cast

from flask import current_app, has_app_context

DATA = Path(__file__).parent / "data"
CATALOG = DATA / "jukjeon-menus.csv"
SOURCE_URL = "https://www.dankook.ac.kr/web/kor/1947_commons"
SNAPSHOT_DATE = date(2026, 11, 18)


@dataclass(frozen=True)
class Menu:
    corner: str
    name: str
    price_won: int
    source_sold_out: bool


@cache
def read_catalog() -> tuple[Menu, ...]:
    with CATALOG.open(encoding="utf-8", newline="") as source:
        return tuple(
            Menu(
                row["corner"],
                row["name"],
                int(row["price_won"]),
                row["source_sold_out"] == "1",
            )
            for row in csv.DictReader(source)
        )


def validate_corners(values: object) -> tuple[str, ...]:
    known = {menu.corner for menu in read_catalog()}
    if (
        not isinstance(values, (list, tuple))
        or len(values) != 5
        or not all(isinstance(item, str) and item in known for item in values)
        or len(set(values)) != 5
    ):
        raise ValueError(
            "active_corners에는 등록된 서로 다른 식당을 정확히 5곳 지정하세요."
        )
    return tuple(values)


def load_corners() -> tuple[str, ...]:
    config = json.loads((DATA / "active-corners.json").read_text(encoding="utf-8"))
    return validate_corners(
        config.get("active_corners") if isinstance(config, dict) else None
    )


def active_corners() -> tuple[str, ...]:
    if has_app_context():
        return cast(tuple[str, ...], current_app.config["ACTIVE_CORNERS"])
    return load_corners()
