"""Run inside an edge app container. Compare two separate Flask clients against the same DB."""

import json
import os
from collections import Counter
from statistics import median, quantiles
from time import perf_counter
from unittest.mock import patch

from app import create_app, orders


def run() -> None:
    for mode, url in (("OFF", None), ("ON", os.environ["REDIS_URL"])):
        app = create_app({"REDIS_URL": url})
        client = app.test_client()
        states: Counter[str] = Counter()
        ms: list[float] = []
        with patch.object(orders, "list_menus", wraps=orders.list_menus) as real_select:
            for _ in range(40):
                start = perf_counter()
                response = client.get("/api/menus")
                ms.append(1000 * (perf_counter() - start))
                assert response.status_code == 200
                assert len({m["restaurant_name"] for m in response.get_json()["menus"]}) == 5
                states[response.headers["X-Menu-Cache"]] += 1
            assert mode != "OFF" or real_select.call_count == 40
            assert mode != "ON" or states["HIT"] > 0
            print(json.dumps({
                "node": os.environ["APP_NODE"], "mode": mode, "requests": len(ms),
                "catalog_sql": real_select.call_count, "cache": dict(states),
                "p50_ms": round(median(ms), 2),
                "p95_ms": round(quantiles(ms, n=100, method="inclusive")[94], 2),
            }))


if __name__ == "__main__":
    run()
