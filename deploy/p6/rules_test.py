"""Build the deterministic promtool matrix (JSON is a YAML-compatible syntax)."""

import argparse
import json
from pathlib import Path
from typing import Any

STEP = 10
TICKS = 121
NODES = ("edge-app-01", "edge-app-02")
BOUNDS = (0.025, 0.05, 0.1, 0.3, 0.6, 0.7, 1, 2, 5)
BUSINESS = "CampusBusinessHttpErrors"
MENU = "CampusMenuLatency"
ORDER = "CampusOrderCreateLatency"
ANNOTATIONS = {
    BUSINESS: {
        "summary": "Business API HTTP 5xx ratio exceeds 1%",
        "description": "Five-minute HTTP responses, at least 100 samples, sustained for one minute. Inspect both ingress nodes and application readiness; verify business results separately.",
    },
    MENU: {
        "summary": "Menu API successful HTTP p95 exceeds 300ms",
        "description": "Five-minute successful HTTP responses, at least 100 samples, sustained for three minutes. Check cache and database latency; HTTP success is not a business-integrity verdict.",
    },
    ORDER: {
        "summary": "New order HTTP 201 p95 exceeds 700ms",
        "description": "Five-minute first-acceptance HTTP 201 responses, at least 100 samples, sustained for three minutes. Inspect writer contention and application latency; replay responses are excluded.",
    },
}


def series(name: str, labels: dict[str, str], values: list[float]) -> dict[str, str]:
    label_text = ",".join(f'{key}="{value}"' for key, value in sorted(labels.items()))
    return {
        "series": f"{name}{{{label_text}}}",
        "values": " ".join(f"{value:.12g}" for value in values),
    }


def health(
    *,
    missing: str = "",
    stale: str = "",
    down: str = "",
    no_target: str = "",
    events_missing: str = "",
    events_partial: str = "",
    rejected_result: str = "",
) -> list[dict[str, str]]:
    result = []
    for node in NODES:
        if node == no_target:
            continue
        labels = {"job": "campus", "instance": node + ":9100", "node": node}
        result.append(series("up", labels, [0.0 if node == down else 1.0] * TICKS))
        for outcome in ("accepted", "invalid", "legacy"):
            if (
                node == events_missing
                or node == events_partial
                and outcome == "invalid"
            ):
                continue
            increments = [
                float(i == 37 and node == NODES[1] and outcome == rejected_result)
                for i in range(TICKS)
            ]
            result.append(
                series(
                    "campus_ingress_collector_events_total",
                    labels | {"result": outcome},
                    cumulative(increments),
                )
            )
        if node != missing:
            timestamps = [
                0.0 if node == stale else float(i * STEP) for i in range(TICKS)
            ]
            result.append(
                series(
                    "campus_ingress_collector_last_success_timestamp_seconds",
                    labels,
                    timestamps,
                )
            )
    return result


def cumulative(increments: list[float], *, reset_at: int = -1) -> list[float]:
    result = [0.0]
    for i in range(1, TICKS):
        result.append(0.0 if i == reset_at else result[-1] + increments[i])
    return result


def counter(
    operation: str,
    increments: list[float],
    *,
    outcome: str = "success",
    code: str = "2xx",
    node: str = NODES[0],
    reset_at: int = -1,
) -> dict[str, str]:
    labels = {
        "job": "campus",
        "instance": node + ":9100",
        "node": node,
        "app": node,
        "operation": operation,
        "outcome": outcome,
        "code_class": code,
    }
    return series(
        "campus_ingress_requests_total",
        labels,
        cumulative(increments, reset_at=reset_at),
    )


def histogram(
    operation: str,
    count: float,
    latencies: list[float],
    *,
    node: str = NODES[0],
    outcome: str = "success",
    exact_p95: float | None = None,
    reset_at: int = -1,
) -> list[dict[str, str]]:
    labels = {
        "job": "campus",
        "instance": node + ":9100",
        "node": node,
        "app": node,
        "operation": operation,
        "outcome": outcome,
    }
    result = [
        series(
            "campus_ingress_duration_seconds_count",
            labels,
            cumulative([count] * TICKS, reset_at=reset_at),
        )
    ]
    for bound in (*BOUNDS, float("inf")):
        increments = [
            count
            * (
                float(value <= bound)
                if exact_p95 is None
                else (0.95 if exact_p95 <= bound < 1 else float(bound >= 1))
            )
            for value in latencies
        ]
        result.append(
            series(
                "campus_ingress_duration_seconds_bucket",
                labels | {"le": "+Inf" if bound == float("inf") else f"{bound:g}"},
                cumulative(increments, reset_at=reset_at),
            )
        )
    return result


def sample(labels: str, value: float = 1) -> dict[str, Any]:
    return {"labels": labels, "value": value}


def query(expr: str, when: str, expected: list[dict[str, Any]]) -> dict[str, Any]:
    return {"expr": expr, "eval_time": when, "exp_samples": expected}


def state(
    alert: str, when: str, status: str | None, *, operation: str = ""
) -> dict[str, Any]:
    selector = f'ALERTS{{alertname="{alert}"}}'
    labels = {"alertname": alert, "severity": "page" if alert == BUSINESS else "ticket"}
    if status:
        labels["alertstate"] = status
    if operation:
        labels["operation"] = operation
    rendered = (
        "ALERTS{" + ",".join(f'{k}="{v}"' for k, v in sorted(labels.items())) + "}"
    )
    return query(selector, when, [sample(rendered)] if status else [])


def alert(
    alert: str, when: str, firing: bool, *, operation: str = ""
) -> dict[str, Any]:
    labels = {"severity": "page" if alert == BUSINESS else "ticket"}
    if operation:
        labels["operation"] = operation
    return {
        "alertname": alert,
        "eval_time": when,
        "exp_alerts": [{"exp_labels": labels, "exp_annotations": ANNOTATIONS[alert]}]
        if firing
        else [],
    }


def case(
    name: str,
    inputs: list[dict[str, str]],
    expressions: list[dict[str, Any]],
    alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "interval": "10s",
        "input_series": inputs,
        "promql_expr_test": expressions,
        "alert_rule_test": alerts or [],
    }


def build() -> dict[str, Any]:
    tests = []
    root_labels = {"node": "ops-01", "mountpoint": "/"}
    for title, available, total in (
        ("absolute", 3 * 1024**3, 10 * 1024**3),
        ("ratio", 6 * 1024**3, 100 * 1024**3),
    ):
        tests.append(
            case(
                f"ops-root-{title}-capacity-pending-firing-resolved",
                [
                    series(
                        "node_filesystem_size_bytes",
                        root_labels,
                        [float(total)] * TICKS,
                    ),
                    series(
                        "node_filesystem_avail_bytes",
                        root_labels,
                        [
                            float(available if 1 <= i <= 24 else total // 2)
                            for i in range(TICKS)
                        ],
                    ),
                ],
                [
                    query(
                        'count(ALERTS{alertname="CampusDataDiskLow",alertstate="pending"})',
                        "10s",
                        [sample("{}")],
                    ),
                    query(
                        'count(ALERTS{alertname="CampusDataDiskLow",alertstate="firing"})',
                        "3m10s",
                        [sample("{}")],
                    ),
                    query('ALERTS{alertname="CampusDataDiskLow"}', "4m10s", []),
                ],
            )
        )
    for title, available, total in (
        ("absolute", 4 * 1024**3, 20 * 1024**3),
        ("ratio", 6 * 1024**3, 40 * 1024**3),
    ):
        tests.append(
            case(
                f"ops-root-{title}-boundary-is-not-low",
                [
                    series(
                        "node_filesystem_size_bytes",
                        root_labels,
                        [float(total)] * TICKS,
                    ),
                    series(
                        "node_filesystem_avail_bytes",
                        root_labels,
                        [float(available)] * TICKS,
                    ),
                ],
                [query('ALERTS{alertname="CampusDataDiskLow"}', "10m", [])],
            )
        )
    tests.append(
        case(
            "ops-root-missing-backup-fires-without-dedicated-disk",
            [series("node_filesystem_size_bytes", root_labels, [20 * 1024**3] * TICKS)],
            [
                query(
                    'count(ALERTS{alertname="CampusBackupMissing",alertstate="pending"})',
                    "1m",
                    [sample("{}")],
                ),
                query(
                    'count(ALERTS{alertname="CampusBackupMissing",alertstate="firing"})',
                    "10m",
                    [sample("{}")],
                ),
            ],
        )
    )
    tests.append(
        case(
            "ops-root-stale-backup-fires-and-fresh-backup-clears",
            [
                series(
                    "node_filesystem_size_bytes", root_labels, [20 * 1024**3] * TICKS
                ),
                series(
                    "campus_meals_backup_snapshot_started_seconds",
                    {"node": "ops-01"},
                    [0.0 if i < 100 else float(i * STEP) for i in range(TICKS)],
                ),
            ],
            [
                query('ALERTS{alertname="CampusBackupStale"}', "15m", []),
                query(
                    'count(ALERTS{alertname="CampusBackupStale",alertstate="firing"})',
                    "15m10s",
                    [sample("{}")],
                ),
                query('ALERTS{alertname="CampusBackupStale"}', "16m40s", []),
                query('ALERTS{alertname="CampusBackupMissing"}', "10m", []),
            ],
        )
    )
    ratio = "campus:business_5xx_ratio:rate5m"
    p95 = "campus:operation_success_latency:p95_5m"
    coverage = "campus:ingress_collection_complete"
    complete = sample("campus:ingress_collection_complete{}")
    # Sustained error starts at 6m10s, then the five-minute window clears.
    errors = [50.0 if 37 <= i <= 72 else 0.0 for i in range(TICKS)]
    tests.append(
        case(
            "http-error-state-transitions",
            health()
            + [
                counter("order_create", [100.0] * TICKS),
                counter("order_create", errors, outcome="server_error", code="5xx"),
            ],
            [
                state(BUSINESS, "6m", None),
                state(BUSINESS, "6m10s", "pending"),
                state(BUSINESS, "7m", "pending"),
                state(BUSINESS, "7m10s", "firing"),
                state(BUSINESS, "18m", None),
            ],
            [
                alert(BUSINESS, "7m", False),
                alert(BUSINESS, "7m10s", True),
                alert(BUSINESS, "18m", False),
            ],
        )
    )
    for operation, name, boundary in (
        ("menu_api", MENU, 0.3),
        ("order_create", ORDER, 0.7),
    ):
        latency = [2.0 if i <= 24 else 0.05 for i in range(TICKS)]
        tests.append(
            case(
                operation + "-latency-state-transitions",
                health() + histogram(operation, 100, latency),
                [
                    state(name, "10s", "pending", operation=operation),
                    state(name, "3m", "pending", operation=operation),
                    state(name, "3m10s", "firing", operation=operation),
                    state(name, "10m", None, operation=operation),
                ],
                [
                    alert(name, "3m", False, operation=operation),
                    alert(name, "3m10s", True, operation=operation),
                    alert(name, "10m", False, operation=operation),
                ],
            )
        )
        tests.append(
            case(
                operation + "-exact-threshold-is-not-an-alert",
                health()
                + histogram(operation, 100, [boundary] * TICKS, exact_p95=boundary),
                [
                    query(
                        f'{p95}{{operation="{operation}"}}',
                        "5m",
                        [sample(f'{p95}{{operation="{operation}"}}', boundary)],
                    ),
                    state(name, "10m", None, operation=operation),
                ],
                [alert(name, "10m", False, operation=operation)],
            )
        )
    tests.append(
        case(
            "exact-one-percent-is-not-an-alert",
            health()
            + [
                counter("menu_api", [99.0] * TICKS),
                counter("menu_api", [1.0] * TICKS, outcome="server_error", code="5xx"),
            ],
            [
                query(ratio, "5m", [sample(ratio + "{}", 0.01)]),
                state(BUSINESS, "10m", None),
            ],
            [alert(BUSINESS, "10m", False)],
        )
    )
    tests.append(
        case(
            "absent-error-series-is-zero-only-with-enough-real-requests",
            health() + [counter("menu_api", [100.0] * TICKS)],
            [
                query(ratio, "5m", [sample(ratio + "{}", 0)]),
                query(coverage, "5m", [complete]),
                state(BUSINESS, "10m", None),
            ],
        )
    )
    tests.append(
        case(
            "zero-traffic-is-no-data-not-success",
            health()
            + [counter("menu_api", [0.0] * TICKS)]
            + histogram("menu_api", 0, [0.05] * TICKS),
            [
                query(ratio, "5m", []),
                query(p95, "5m", []),
                query(coverage, "5m", [complete]),
                state(BUSINESS, "10m", None),
                state(MENU, "10m", None),
            ],
        )
    )
    tests.append(
        case(
            "absent-http-series-is-no-data",
            health(),
            [
                query(ratio, "5m", []),
                query(p95, "5m", []),
                query(coverage, "5m", [complete]),
            ],
        )
    )
    tests.append(
        case(
            "insufficient-samples-suppress-percentages-and-latency",
            health()
            + [counter("menu_api", [1.0] * TICKS, outcome="server_error", code="5xx")]
            + histogram("menu_api", 1, [2.0] * TICKS),
            [
                query(ratio, "5m", []),
                query(p95, "5m", []),
                state(BUSINESS, "10m", None),
                state(MENU, "10m", None),
            ],
        )
    )
    tests.append(
        case(
            "exactly-one-hundred-samples-are-eligible",
            health()
            + [counter("menu_api", [100 / 30] * TICKS)]
            + histogram("menu_api", 100 / 30, [0.05] * TICKS),
            [
                query(
                    "round(campus:business_requests:increase5m)",
                    "5m",
                    [sample("{}", 100)],
                ),
                query(ratio, "5m", [sample(ratio + "{}", 0)]),
                query(f"count({p95})", "5m", [sample("{}", 1)]),
            ],
        )
    )
    tests.append(
        case(
            "health-assets-authentication-html-do-not-dilute-errors",
            health()
            + [
                counter("order_create", [95.0] * TICKS),
                counter(
                    "order_create", [5.0] * TICKS, outcome="server_error", code="5xx"
                ),
                *[
                    counter(op, [100000.0] * TICKS)
                    for op in (
                        "health",
                        "assets",
                        "authentication",
                        "orders_page",
                        "menu_page",
                    )
                ],
            ],
            [query(ratio, "5m", [sample(ratio + "{}", 0.05)])],
            [alert(BUSINESS, "5m", True)],
        )
    )
    tests.append(
        case(
            "counter-reset-does-not-create-an-error-spike",
            health()
            + [counter("menu_api", [100.0] * TICKS, reset_at=30)]
            + histogram("menu_api", 100, [0.05] * TICKS, reset_at=30),
            [
                query(ratio, "5m10s", [sample(ratio + "{}", 0)]),
                query(
                    "campus:business_requests:rate5m > bool 0",
                    "5m10s",
                    [sample("{}", 1)],
                ),
                state(BUSINESS, "8m", None),
                state(MENU, "8m", None),
            ],
        )
    )
    tests.append(
        case(
            "histograms-are-pooled-not-per-app-quantiles-averaged",
            health()
            + histogram("order_create", 90, [0.1] * TICKS, node=NODES[0])
            + histogram("order_create", 10, [1.0] * TICKS, node=NODES[1]),
            [
                query(
                    f'{p95}{{operation="order_create"}}',
                    "5m",
                    [sample(f'{p95}{{operation="order_create"}}', 0.85)],
                )
            ],
        )
    )
    tests.append(
        case(
            "replay-and-failure-latencies-do-not-pollute-first-acceptance",
            health()
            + histogram("order_create", 100, [0.05] * TICKS)
            + histogram("order_create", 10000, [5.0] * TICKS, outcome="replay")
            + histogram("order_create", 10000, [5.0] * TICKS, outcome="server_error"),
            [
                query(
                    f'{p95}{{operation="order_create"}}',
                    "5m",
                    [sample(f'{p95}{{operation="order_create"}}', 0.04875)],
                ),
                state(ORDER, "10m", None),
            ],
        )
    )
    # The condition itself lasts less than for:1m; recovery traffic clears it.
    pulse = [300.0 if i == 37 else 0.0 for i in range(TICKS)]
    traffic = [100000.0 if i == 38 else 100.0 for i in range(TICKS)]
    tests.append(
        case(
            "brief-condition-resolves-before-page-for",
            health()
            + [
                counter("menu_api", traffic),
                counter("menu_api", pulse, outcome="server_error", code="5xx"),
            ],
            [
                state(BUSINESS, "6m10s", "pending"),
                state(BUSINESS, "6m20s", None),
                state(BUSINESS, "7m10s", None),
            ],
            [alert(BUSINESS, "7m10s", False)],
        )
    )
    for condition, status, name in (
        ("missing", "1m", "CampusIngressCollectorMissing"),
        ("stale", "1m40s", "CampusIngressCollectorStale"),
        ("down", "1m", "CampusNodeMissing"),
        ("no_target", "1m", "CampusIngressTargetMissing"),
    ):
        inputs = (
            health(**{condition: NODES[1]})
            + [counter("menu_api", [100.0] * TICKS, outcome="server_error", code="5xx")]
            + histogram("menu_api", 100, [2.0] * TICKS)
        )
        tests.append(
            case(
                "incomplete-collection-" + condition,
                inputs,
                [
                    query(coverage, "5m", [sample(coverage + "{}", 0)]),
                    query(
                        "campus:ingress_collection_coverage:ratio",
                        "5m",
                        [sample("campus:ingress_collection_coverage:ratio{}", 0.5)],
                    ),
                    query(ratio, "5m", []),
                    query(p95, "5m", []),
                    query(
                        f'count(ALERTS{{alertname="{name}",alertstate="firing"}})',
                        status,
                        [sample("{}", 1)],
                    ),
                    state(BUSINESS, "10m", None),
                    state(MENU, "10m", None),
                ],
            )
        )
    for rejected in ("invalid", "legacy"):
        quality_alert = "CampusIngressLogRejected"
        tests.append(
            case(
                rejected + "-event-with-fresh-heartbeat-gates-sli-until-clean-window",
                health(rejected_result=rejected)
                + [counter("menu_api", [100.0] * TICKS)]
                + histogram("menu_api", 100, [0.05] * TICKS),
                [
                    query(coverage, "6m", [complete]),
                    query(coverage, "6m10s", [sample(coverage + "{}", 0)]),
                    query(ratio, "7m10s", []),
                    query(p95, "7m10s", []),
                    query(
                        f'count(ALERTS{{alertname="{quality_alert}",alertstate="pending"}})',
                        "6m10s",
                        [sample("{}", 1)],
                    ),
                    query(
                        f'count(ALERTS{{alertname="{quality_alert}",alertstate="firing"}})',
                        "7m10s",
                        [sample("{}", 1)],
                    ),
                    query(f'ALERTS{{alertname="{quality_alert}"}}', "11m20s", []),
                    query(coverage, "11m20s", [complete]),
                    query(ratio, "11m20s", [sample(ratio + "{}", 0)]),
                    query(f"count({p95})", "11m20s", [sample("{}", 1)]),
                ],
            )
        )
    for missing in ("events_missing", "events_partial"):
        tests.append(
            case(
                missing + "-gates-sli-despite-fresh-heartbeat",
                health(**{missing: NODES[1]})
                + [counter("menu_api", [100.0] * TICKS)]
                + histogram("menu_api", 100, [0.05] * TICKS),
                [
                    query(coverage, "5m", [sample(coverage + "{}", 0)]),
                    query(ratio, "5m", []),
                    query(p95, "5m", []),
                    query(
                        'count(ALERTS{alertname="CampusIngressLogMetricsMissing",alertstate="firing"})',
                        "1m",
                        [sample("{}", 1)],
                    ),
                ],
            )
        )
    return {
        "rule_files": ["alerts.yml"],
        "evaluation_interval": "10s",
        "fuzzy_compare": True,
        "group_eval_order": ["campus", "campus-service-sli", "campus-service-alerts"],
        "tests": tests,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = Path(__file__).with_name("alerts.test.yml")
    expected = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
    if args.write:
        target.write_text(expected, encoding="utf-8", newline="\n")
    elif target.read_text(encoding="utf-8") != expected:
        raise SystemExit("alerts.test.yml differs from its deterministic test matrix")
    print(f"rule_matrix_cases={len(build()['tests'])}")


if __name__ == "__main__":
    main()
