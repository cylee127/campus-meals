import json
from typing import Any

import pytest

from deploy.p6.edge_metrics import BUCKETS, PREFIX, observe


def event(**changes: Any) -> str:
    return json.dumps(
        {
            "schema": 2,
            "ingress": "edge-app-01",
            "app": "edge-app-02",
            "operation": "menu_api",
            "method": "GET",
            "status": 200,
            "seconds": 0.15,
            "cache": "HIT",
        }
        | changes
    )


@pytest.mark.parametrize(
    ("operation", "method", "status", "outcome"),
    [
        ("menu_api", "GET", 200, "success"),
        ("menu_api", "GET", 201, "other"),
        ("order_create", "POST", 201, "success"),
        ("order_create", "POST", 200, "replay"),
        ("order_create", "POST", 202, "other"),
        ("order_history", "GET", 200, "success"),
        ("order_detail", "GET", 200, "success"),
        ("order_cancel", "POST", 200, "success"),
        ("order_create_html", "POST", 303, "redirect"),
        ("menu_page", "GET", 200, "success"),
        ("orders_page", "GET", 200, "success"),
        ("order_cancel_html", "POST", 303, "redirect"),
        ("health", "GET", 200, "success"),
        ("assets", "GET", 304, "redirect"),
        ("staff", "POST", 200, "success"),
        ("authentication", "POST", 401, "client_error"),
        ("order_create", "POST", 503, "server_error"),
        ("other", "HEAD", 100, "other"),
    ],
)
def test_operation_and_outcome_stay_distinct(
    operation: str, method: str, status: int, outcome: str
) -> None:
    values: dict[str, float] = {}
    assert (
        observe(
            values,
            event(operation=operation, method=method, status=status),
            "edge-app-01",
        )
        == "accepted"
    )
    labels = f'app="edge-app-02",operation="{operation}",outcome="{outcome}"'
    assert (
        values[f'{PREFIX}requests_total{{{labels},code_class="{status // 100}xx"}}']
        == 1
    )
    assert values[f"{PREFIX}duration_seconds_count{{{labels}}}"] == 1


def test_success_and_failure_buckets_have_separate_denominators() -> None:
    values: dict[str, float] = {}
    for duration in (0.3, 0.300001, 0.7, 0.700001):
        observe(values, event(seconds=duration), "edge-app-01")
    observe(values, event(seconds=2, status=503), "edge-app-01")
    labels = 'app="edge-app-02",operation="menu_api",outcome="success"'
    assert values[f'{PREFIX}duration_seconds_bucket{{{labels},le="0.3"}}'] == 1
    assert values[f'{PREFIX}duration_seconds_bucket{{{labels},le="0.7"}}'] == 3
    assert values[f'{PREFIX}duration_seconds_bucket{{{labels},le="+Inf"}}'] == 4
    buckets = [
        values[f'{PREFIX}duration_seconds_bucket{{{labels},le="{bound:g}"}}']
        for bound in BUCKETS
    ]
    assert buckets == sorted(buckets)
    assert (
        sum(
            value
            for key, value in values.items()
            if key.startswith(PREFIX + "requests_total")
        )
        == 5
    )
    failure = 'app="edge-app-02",operation="menu_api",outcome="server_error"'
    assert values[f"{PREFIX}duration_seconds_count{{{failure}}}"] == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"schema": True},
        {"schema": 3},
        {"schema": "2"},
        {"ingress": "edge-app-02"},
        {"seconds": float("nan")},
        {"seconds": "Infinity"},
        {"seconds": -0.1},
        {"seconds": True},
        {"seconds": []},
        {"seconds": {}},
        {"seconds": "missing"},
        {"status": True},
        {"status": 200.0},
        {"status": "200"},
        {"status": 600},
        {"status": 99},
        {"status": []},
        {"method": []},
        {"method": "get"},
        {"operation": "order_create", "method": "GET"},
        {"method": "POST"},
    ],
)
def test_invalid_event_does_not_change_counters(changes: dict[str, Any]) -> None:
    values: dict[str, float] = {}
    assert observe(values, event(**changes), "edge-app-01") == "invalid"
    assert not values


@pytest.mark.parametrize(
    "message", ["malformed", "[]", "null", '{"seconds":0}', "x" * 8193]
)
def test_bad_json_and_oversized_event_are_ignored(message: str) -> None:
    values: dict[str, float] = {}
    assert observe(values, message, "edge-app-01") == "invalid"
    assert not values


@pytest.mark.parametrize(
    "label", ["/students/private-id?token=secret", [], {}, 123, None]
)
def test_unknown_and_unhashable_labels_are_bounded(label: Any) -> None:
    values: dict[str, float] = {}
    assert (
        observe(values, event(app=label, operation=label, cache=label), "edge-app-01")
        == "accepted"
    )
    assert (
        values[
            f'{PREFIX}requests_total{{app="none",operation="other",outcome="success",code_class="2xx"}}'
        ]
        == 1
    )
    assert all("private-id" not in key and "secret" not in key for key in values)


def test_cache_only_counts_menu_operations_and_known_cache_results() -> None:
    values: dict[str, float] = {}
    for operation, method, cache in [
        ("menu_api", "GET", "HIT"),
        ("menu_page", "GET", "MISS"),
        ("order_create", "POST", "HIT"),
        ("menu_api", "GET", "private"),
    ]:
        observe(
            values,
            event(operation=operation, method=method, cache=cache),
            "edge-app-01",
        )
    assert (
        sum(
            value
            for key, value in values.items()
            if key.startswith(PREFIX + "menu_cache_total")
        )
        == 2
    )


@pytest.mark.parametrize("schema", [None, 1])
def test_legacy_event_never_populates_new_metrics(schema: Any) -> None:
    values: dict[str, float] = {}
    assert observe(values, event(schema=schema), "edge-app-01") == "legacy"
    assert not values
