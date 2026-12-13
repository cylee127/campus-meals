"""Validate required dashboard meanings without assuming a fixed panel count."""

import json
from pathlib import Path
from typing import Any

REQUIRED_PANELS = {
    1: "노드 CPU 사용률",
    2: "노드 메모리 사용률",
    3: "업무 API HTTP 5xx 비율 · 5분",
    4: "메뉴 API 성공 HTTP 응답 p95 · 5분",
    9: "신규 주문 최초 접수 HTTP 응답 p95 · 5분",
    10: "신규 주문 최초 접수와 멱등 재시도 · 초당 응답",
    11: "업무 API 작업별 요청률 · 5분",
    12: "작업별 성공 표본 수 · 5분",
    13: "Ingress 수집기 마지막 성공 이후 시간",
    14: "Ingress 수집 범위 · 기대 2대",
}

# These operational definitions must change deliberately with their rules and
# regression evidence. Additional panels remain unrestricted.
REQUIRED_QUERIES = {
    3: "campus:business_5xx_ratio:rate5m",
    4: 'campus:operation_success_latency:p95_5m{operation="menu_api"}',
    9: 'campus:operation_success_latency:p95_5m{operation="order_create"}',
    10: 'sum by(outcome)(rate(campus_ingress_requests_total{operation="order_create",outcome=~"success|replay"}[5m]))',
    11: "campus:operation_requests:rate5m",
    12: "campus:operation_success_samples:increase5m",
    13: 'time()-campus_ingress_collector_last_success_timestamp_seconds{job="campus",node=~"edge-app-0[12]"}',
    14: "campus:ingress_collection_coverage:ratio",
}


def validate_dashboard(value: dict[str, Any]) -> None:
    if value.get("uid") != "campus-meals" or not isinstance(value.get("panels"), list):
        raise ValueError("Expected the campus-meals provisioned dashboard.")
    panels = value["panels"]
    ids: set[int] = set()
    for panel in panels:
        if (
            not isinstance(panel, dict)
            or type(panel.get("id")) is not int
            or panel["id"] in ids
        ):
            raise ValueError("Dashboard panel IDs must be distinct integers.")
        ids.add(panel["id"])
        if (
            panel["id"] in REQUIRED_PANELS
            and panel.get("title") != REQUIRED_PANELS[panel["id"]]
        ):
            raise ValueError("A required operational panel has changed meaning.")
        targets = panel.get("targets", [])
        if not targets or len({target.get("refId") for target in targets}) != len(
            targets
        ):
            raise ValueError("Every panel needs distinct query references.")
        for target in targets:
            expression = target.get("expr")
            if not isinstance(expression, str) or not expression.strip():
                raise ValueError("Every target needs a PromQL expression.")
            if "campus_http_" in expression or "campus_menu_cache_total" in expression:
                raise ValueError("Legacy metrics cannot be mixed into schema-2 panels.")
        if panel["id"] in REQUIRED_QUERIES:
            expected = "".join(REQUIRED_QUERIES[panel["id"]].split())
            if len(targets) != 1 or "".join(targets[0]["expr"].split()) != expected:
                raise ValueError("A required panel uses the wrong metric definition.")
    if not set(REQUIRED_PANELS) <= ids:
        raise ValueError("A required operational panel is missing.")


def load_dashboard(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    validate_dashboard(value)
    return value
