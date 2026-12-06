"""Small in-process caches for hot, rarely-changing reads (ARCHITECTURE §15.6).

Course, org and platform settings and assignment documents are read on
every tutor message but change rarely. They are cached per process for a
short TTL, and the :class:`~v2.store.Store` write methods invalidate the
entry in the same process; other Cloud Run instances catch up within the
TTL. Membership and quota counters are never cached, so removals and
budgets take effect immediately.

Entries are keyed by the database object as well, so separate databases
(tests) never share entries. Parsed assignments are cached by version, so
an updated assignment is never served from a stale parse.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Any

from platform_config import get as cfg

# TTLs and sizes: config/platform-config.yaml (cache.*).

_MISSING = object()
_entries: OrderedDict[tuple, tuple[float, Any]] = OrderedDict()
_parsed: OrderedDict[tuple, Any] = OrderedDict()
stats = {"hits": 0, "misses": 0}


def _key(db: Any, kind: str, key: tuple) -> tuple:
    return (id(db), kind, *key)


def get(db: Any, kind: str, *key: str) -> Any:
    """Return the cached value, or the module sentinel ``MISSING``."""
    k = _key(db, kind, key)
    hit = _entries.get(k)
    if hit is None or time.monotonic() - hit[0] > cfg().cache.ttl_s.get(kind, 30.0):
        stats["misses"] += 1
        return _MISSING
    _entries.move_to_end(k)
    stats["hits"] += 1
    return hit[1]


def put(db: Any, kind: str, *key_and_value: Any) -> None:
    *key, value = key_and_value
    k = _key(db, kind, tuple(key))
    _entries[k] = (time.monotonic(), value)
    _entries.move_to_end(k)
    while len(_entries) > cfg().cache.max_entries:
        _entries.popitem(last=False)


def invalidate(db: Any, kind: str, *key: str) -> None:
    _entries.pop(_key(db, kind, key), None)


def parsed_assignment(ch: str, aid: str, doc: dict):
    """``Assignment.from_dict`` memoised by (course, id, version, updated_at)."""
    from aita_format import Assignment
    k = (ch, aid, doc.get("version"), str(doc.get("updated_at")))
    a = _parsed.get(k)
    if a is None:
        a = Assignment.from_dict(doc["assignment"])
        _parsed[k] = a
        while len(_parsed) > cfg().cache.max_parsed_assignments:
            _parsed.popitem(last=False)
    else:
        _parsed.move_to_end(k)
    return a


def clear() -> None:
    _entries.clear()
    _parsed.clear()
    stats.update(hits=0, misses=0)


MISSING = _MISSING
