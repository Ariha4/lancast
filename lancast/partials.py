"""
Where half-received files wait so an interrupted transfer can resume.

Incoming bytes go to <dest>/.lancast-partial/<sender>-<sha256>.part and only
move to their real name once the whole file has arrived and its hash matches.

The sender's certificate fingerprint is part of the name, so one peer can't
append to, or find out about, another peer's half-finished upload. Neither
half of the name is free text chosen by the peer, so there's no path to escape.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

PARTIAL_DIR_NAME = ".lancast-partial"
MAX_PARTIALS_PER_SENDER = 3
PARTIAL_MAX_AGE_SEC = 7 * 24 * 3600.0

# Partials being written right now. Two connections appending to the same file
# would interleave their bytes, so each path has at most one writer.
_in_use: set[Path] = set()
_in_use_lock = threading.Lock()


class PartialInUseError(Exception):
    """Another connection is already receiving this exact file from this sender."""


def claim_partial(dest_dir: Path, sender_id: str, content_hash: bytes) -> Path:
    """Reserve the partial file for this sender + content. Pair with release_partial()."""
    partial_dir = dest_dir.resolve() / PARTIAL_DIR_NAME
    partial_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    partial_path = partial_dir / f"{sender_id}-{content_hash.hex()}.part"
    with _in_use_lock:
        if partial_path in _in_use:
            raise PartialInUseError(partial_path.name)
        _prune(partial_dir, sender_id, keep=partial_path)
        _in_use.add(partial_path)
    return partial_path


def release_partial(partial_path: Path) -> None:
    with _in_use_lock:
        _in_use.discard(partial_path)


def _prune(partial_dir: Path, sender_id: str, keep: Path) -> None:
    """Bound the disk space abandoned transfers can hold.

    Deletes partials nobody has touched for a week, then this sender's oldest
    ones until there is room for `keep` within the per-sender limit.
    """
    idle = [path for path in partial_dir.glob("*.part") if path != keep and path not in _in_use]
    idle.sort(key=lambda path: path.stat().st_mtime, reverse=True)  # newest first
    oldest_allowed = time.time() - PARTIAL_MAX_AGE_SEC
    kept_for_sender = 0
    for path in idle:
        from_this_sender = path.name.startswith(f"{sender_id}-")
        over_limit = from_this_sender and kept_for_sender >= MAX_PARTIALS_PER_SENDER - 1
        if over_limit or path.stat().st_mtime < oldest_allowed:
            path.unlink(missing_ok=True)
        elif from_this_sender:
            kept_for_sender += 1
