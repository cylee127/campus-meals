"""Seed an empty development database. Never seed over restored business data."""

import json
import sys

from app.db import now_kst, transaction
from app.seed import seed

with transaction() as cursor:
    cursor.execute(
        "SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM orders)"
        " + (SELECT COUNT(*) FROM restaurants) AS existing"
    )
    empty = cursor.fetchone()["existing"] == 0
if empty:
    credentials = json.load(sys.stdin)
    seed(
        now_kst().date(),
        credentials["student"],
        credentials["staff"],
        initialize_schema=False,
    )
    print("Initial synthetic catalog seeded.")
else:
    print("Existing business data preserved. Initial seed skipped.")
