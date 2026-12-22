import os
import time
from pathlib import Path

import pytest

from lancast.partials import PARTIAL_MAX_AGE_SEC, PartialInUseError, claim_partial, release_partial


def test_partial_has_one_writer_at_a_time(tmp_path) -> None:
    path = claim_partial(tmp_path, "alice", bytes(32))
    with pytest.raises(PartialInUseError):
        claim_partial(tmp_path, "alice", bytes(32))
    release_partial(path)
    release_partial(claim_partial(tmp_path, "alice", bytes(32)))


def test_abandoned_partials_are_bounded_per_sender_and_by_age(tmp_path) -> None:
    def leave_partial(sender_id: str, number: int, age_sec: float) -> Path:
        path = claim_partial(tmp_path, sender_id, bytes([number]) * 32)
        path.write_bytes(b"data")
        os.utime(path, (time.time() - age_sec,) * 2)
        release_partial(path)
        return path

    expired = leave_partial("bob", 1, PARTIAL_MAX_AGE_SEC + 60)
    recent_from_bob = leave_partial("bob", 2, 500)
    from_alice = [leave_partial("alice", number, age_sec=100 - number) for number in range(5)]

    assert not expired.exists()
    assert recent_from_bob.exists(), "alice's uploads must not evict bob's"
    assert [path.exists() for path in from_alice] == [False, False, True, True, True]
