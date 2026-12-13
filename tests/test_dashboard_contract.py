import copy
from pathlib import Path
from typing import Any

import pytest

from deploy.p6.dashboard_contract import load_dashboard, validate_dashboard


@pytest.fixture
def dashboard() -> dict[str, Any]:
    return load_dashboard(
        Path(__file__).resolve().parents[1] / "deploy/p6/dashboard.json"
    )


def test_extra_panel_does_not_break_the_semantic_contract(
    dashboard: dict[str, Any],
) -> None:
    extra = copy.deepcopy(dashboard["panels"][0])
    extra.update(id=99, title="Additional diagnostic panel")
    dashboard["panels"].append(extra)
    validate_dashboard(dashboard)


@pytest.mark.parametrize(
    "change", ["uid", "missing_order", "duplicate", "renamed", "legacy", "empty_query"]
)
def test_missing_or_misleading_dashboard_is_rejected(
    dashboard: dict[str, Any], change: str
) -> None:
    if change == "uid":
        dashboard["uid"] = "another-service"
    elif change == "missing_order":
        dashboard["panels"] = [p for p in dashboard["panels"] if p["id"] != 9]
    elif change == "duplicate":
        dashboard["panels"].append(copy.deepcopy(dashboard["panels"][0]))
    elif change == "renamed":
        dashboard["panels"][3]["title"] = "All traffic p95"
    else:
        dashboard["panels"][0]["targets"][0]["expr"] = (
            "campus_http_requests_total" if change == "legacy" else ""
        )
    with pytest.raises(ValueError):
        validate_dashboard(dashboard)


@pytest.mark.parametrize(
    ("panel_id", "wrong_query"),
    [
        (9, 'campus:operation_success_latency:p95_5m{operation="menu_api"}'),
        (9, "campus:operation_success_latency:p95_5m"),
        (3, "campus:business_5xx_ratio:rate5m or vector(0)"),
        (12, "campus:operation_requests:increase5m"),
        (14, "up"),
    ],
)
def test_wrong_metric_definition_cannot_keep_a_correct_title(
    dashboard: dict[str, Any], panel_id: int, wrong_query: str
) -> None:
    panel = next(panel for panel in dashboard["panels"] if panel["id"] == panel_id)
    panel["targets"][0]["expr"] = wrong_query
    with pytest.raises(ValueError, match="wrong metric definition"):
        validate_dashboard(dashboard)
