"""Cross-limiter admission: non-mutating reject, single charge on success."""

import threading

import pytest

from airlock.web.limits import RateLimitedError, RateLimiter, admit_all


def test_rejected_admission_leaves_counters_unchanged_across_rollover():
    """Minute window expires; day still full. Reject must not charge the minute.

    Deterministic clock: after rollover, min has capacity and day does not.
    Preflight must not call reserve() to manufacture the exception (that could
    succeed after expiry and mutate capacity before the day reject).
    """
    t = [1000.0]

    def clock():
        return t[0]

    minute = RateLimiter(1, 60, clock=clock)
    day = RateLimiter(1, 86400, clock=clock)
    minute.reserve("ip", 1, now=1000.0)
    day.reserve("ip", 1, now=1000.0)
    assert minute.charged("ip") == 1
    assert day.charged("ip") == 1

    # Minute window expires; day hit remains.
    t[0] = 1061.0
    assert minute.can_admit("ip", 1, now=t[0])[0] is True
    assert day.can_admit("ip", 1, now=t[0])[0] is False

    with pytest.raises(RateLimitedError):
        admit_all([(minute, "ip"), (day, "ip")], 1, now=t[0])

    # Reject left minute uncharged (still 0 in-window after expiry).
    assert minute.charged("ip") == 0
    assert day.charged("ip") == 1


def test_successful_admission_charged_once_at_shared_timestamp():
    t = [5000.0]

    def clock():
        return t[0]

    minute = RateLimiter(2, 60, clock=clock)
    day = RateLimiter(2, 86400, clock=clock)
    admit_all([(minute, "ip"), (day, "ip")], 1, now=t[0])
    assert minute.charged("ip") == 1
    assert day.charged("ip") == 1
    # Same timestamp again fits once more, not double-charged by preflight.
    admit_all([(minute, "ip"), (day, "ip")], 1, now=t[0])
    assert minute.charged("ip") == 2
    assert day.charged("ip") == 2
    with pytest.raises(RateLimitedError):
        admit_all([(minute, "ip"), (day, "ip")], 1, now=t[0])
    assert minute.charged("ip") == 2
    assert day.charged("ip") == 2


def test_failed_commit_rolls_back_earlier_limiters():
    """If a later reserve fails after earlier limiters were charged, undo them.

    Listing the same limiter twice is enough to make preflight succeed and the
    second commit raise: both peeks see an empty window, the first reserve fills
    the limit of 1, the second reserve raises. Earlier distinct limiters must
    not stay charged.
    """
    now = 100.0
    first = RateLimiter(10, 60, clock=lambda: now)
    tight = RateLimiter(1, 60, clock=lambda: now)
    with pytest.raises(RateLimitedError):
        admit_all([(first, "ip"), (tight, "ip"), (tight, "ip")], 1, now=now)
    assert first.charged("ip") == 0
    assert tight.charged("ip") == 0


def test_concurrent_admit_all_never_partially_charges():
    """Many threads share a tight day budget; minute charges must match day."""
    now = 5000.0
    minute = RateLimiter(1000, 60, clock=lambda: now)
    day = RateLimiter(20, 86400, clock=lambda: now)
    accepted = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            admit_all([(minute, "ip"), (day, "ip")], 1, now=now)
        except RateLimitedError:
            return
        with lock:
            accepted.append(1)

    threads = [threading.Thread(target=worker) for _ in range(80)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(accepted) == 20
    assert day.charged("ip") == 20
    assert minute.charged("ip") == 20
