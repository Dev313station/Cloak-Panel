"""Process-wide exclusive lock for layer-mutating operations.

Presets run multi-step sequences (stop conflicting layers, then start their
own) and direct layer routes (WireGuard, kill-switch, AnonSurf, encrypted DNS,
session, whitelisted services) must not interleave with them. One shared lock
keeps preset <-> direct and direct <-> direct mutations mutually exclusive.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Iterator

LOCK = threading.Lock()


def try_acquire() -> bool:
    return LOCK.acquire(blocking=False)


def release() -> None:
    try:
        LOCK.release()
    except RuntimeError:
        pass


def is_locked() -> bool:
    return LOCK.locked()


@contextmanager
def hold() -> Iterator[bool]:
    """Yield True when acquired, False when another operation holds the lock."""
    got = try_acquire()
    try:
        yield got
    finally:
        if got:
            release()
