"""Bounded read-only settlement before reconciliation, never resend orders."""

import time
from collections.abc import Callable


def await_quiescence(
    sample: Callable[[], tuple[int, int, int]],
    maximum: int,
    *,
    timeout: float = 120,
    clock: Callable[[], float] = time.monotonic,
    pause: Callable[[float], None] = time.sleep,
) -> tuple[int, int]:
    """Require three stable reads with no app sessions doing work or open transactions."""
    if not 0 < maximum <= 38400 or not 0 < timeout <= 120:
        raise ValueError("Invalid settlement limits.")
    start = clock()
    same = 0
    last = -1
    while clock() - start < timeout:
        count, active, transactions = sample()
        if not 0 <= count <= maximum or count < last or min(active, transactions) < 0:
            raise ValueError("Inconsistent order or activity counters.")
        same = 0 if active or transactions else (same + 1 if count == last else 1)
        last = count
        if same >= 3 and clock() - start < timeout:
            return count, round((clock() - start) * 1000)
        pause(2)
    raise TimeoutError("Writers have not settled. Preserve both databases.")
