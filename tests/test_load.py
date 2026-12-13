from collections import Counter

from scenarios.load import actions, percentile, summarize
from scenarios.probe import recovery


def test_distinct_students_and_mix() -> None:
    for users in [100, 250, 500, 1000]:
        schedule = actions(users, 73)
        assert Counter(verb for _, verb in schedule) == {
            "order": users * 12 // 10,
            "history": users * 6 // 10,
            "menu": users * 42 // 10,
        }
        assert len({u for u, verb in schedule if verb == "order"}) == users
        assert all(n == 6 for n in Counter(u for u, _ in schedule).values())


def test_invalid_window_and_latency() -> None:
    assert percentile([2, 9, 100]) == 100
    report = summarize([], 100, 30, 10)
    assert report["unsent_in_window"] == 18000
    assert not report["valid_offered_load"] and not report["slo_30min"]


def test_recovery_counts_consecutive_orders_after_injection() -> None:
    samples = [
        {"request_utc": float(i), "response_utc": i + 0.25, "ok": i not in (4, 5)}
        for i in range(16)
    ]
    assert recovery(samples, 3) == {
        "first_request_sent_s": 3,
        "first_of_ten_s": 3.25,
        "tenth_confirmed_s": 12.25,
        "failures_before_confirmed": 2,
        "goal_met": True,
    }
    assert recovery(samples[:15], 3)["first_of_ten_s"] is None
