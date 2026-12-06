"""Minimal in-memory stand-in for google.cloud.firestore AsyncClient.

Supports what src/v2/store.py uses: collection/document refs (nested),
get / set (merge=True deep-merges maps, or merge=[fields]) / update / delete,
``add`` (auto id), ``Increment`` transforms, collection stream, and
``where(filter=FieldFilter(...))`` with == / in / array_contains.
Values are deep-copied on write and read, like a real database.
"""

from __future__ import annotations

import copy
import itertools
from dataclasses import dataclass
from typing import Any

_auto_ids = itertools.count(1)


@dataclass
class Increment:
    value: float


def _resolve(current: Any, new: Any) -> Any:
    """Apply Increment sentinels in *new* against *current* (no merge)."""
    if isinstance(new, Increment):
        return (current if isinstance(current, (int, float)) else 0) + new.value
    if isinstance(new, dict):
        cur = current if isinstance(current, dict) else {}
        return {k: _resolve(cur.get(k), v) for k, v in new.items()}
    return copy.deepcopy(new)


def _deep_merge(current: dict, new: dict) -> None:
    for k, v in new.items():
        if isinstance(v, dict) and isinstance(current.get(k), dict):
            _deep_merge(current[k], v)
        else:
            current[k] = _resolve(current.get(k), v)


@dataclass
class FieldFilter:
    field_path: str
    op_string: str
    value: Any


class Snapshot:
    def __init__(self, ref: DocumentRef, data: dict | None):
        self.reference = ref
        self.id = ref.id
        self._data = data

    @property
    def exists(self) -> bool:
        return self._data is not None

    def to_dict(self) -> dict | None:
        return copy.deepcopy(self._data)


class FakeFirestore:
    def __init__(self):
        self.docs: dict[tuple[str, ...], dict] = {}

    def collection(self, name: str) -> CollectionRef:
        return CollectionRef(self, (name,))

    # Test helpers -----------------------------------------------------------
    def dump(self, *path: str) -> dict | None:
        return copy.deepcopy(self.docs.get(tuple(path)))

    def seed(self, path: str, data: dict) -> None:
        self.docs[tuple(path.split("/"))] = copy.deepcopy(data)


class CollectionRef:
    def __init__(self, db: FakeFirestore, path: tuple[str, ...], filters=(), limit_n=None):
        self.db, self.path, self.filters, self.limit_n = db, path, tuple(filters), limit_n

    def document(self, doc_id: str) -> DocumentRef:
        return DocumentRef(self.db, self.path + (doc_id,))

    def where(self, field_path=None, op_string=None, value=None, *, filter=None):
        f = filter or FieldFilter(field_path, op_string, value)
        return CollectionRef(self.db, self.path, self.filters + (f,), self.limit_n)

    def limit(self, n: int):
        return CollectionRef(self.db, self.path, self.filters, n)

    async def add(self, data: dict):
        ref = self.document(f"auto{next(_auto_ids):08d}")
        await ref.set(data)
        return None, ref

    @staticmethod
    def _match(data: dict, f: FieldFilter) -> bool:
        v = data
        for part in f.field_path.split("."):
            v = v.get(part) if isinstance(v, dict) else None
        if f.op_string == "==":
            return v == f.value
        if f.op_string == "in":
            return v in f.value
        if f.op_string == "array_contains":
            return isinstance(v, list) and f.value in v
        raise NotImplementedError(f.op_string)

    async def stream(self):
        n = 0
        for path in sorted(self.db.docs):
            if len(path) == len(self.path) + 1 and path[:-1] == self.path:
                data = self.db.docs[path]
                if all(self._match(data, f) for f in self.filters):
                    yield Snapshot(DocumentRef(self.db, path), copy.deepcopy(data))
                    n += 1
                    if self.limit_n is not None and n >= self.limit_n:
                        return


class DocumentRef:
    def __init__(self, db: FakeFirestore, path: tuple[str, ...]):
        self.db, self.path = db, path
        self.id = path[-1]

    def collection(self, name: str) -> CollectionRef:
        return CollectionRef(self.db, self.path + (name,))

    async def get(self) -> Snapshot:
        return Snapshot(self, copy.deepcopy(self.db.docs.get(self.path)))

    async def set(self, data: dict, merge=False) -> None:
        if merge is False or self.path not in self.db.docs:
            if merge and isinstance(merge, list):
                data = {k: v for k, v in data.items() if k in merge}
            self.db.docs[self.path] = _resolve(None, data)
            return
        current = self.db.docs[self.path]
        if merge is True:
            _deep_merge(current, data)
        else:
            for k in merge:
                if k in data:
                    current[k] = _resolve(current.get(k), data[k])

    async def update(self, data: dict) -> None:
        if self.path not in self.db.docs:
            raise KeyError(f"No document to update: {'/'.join(self.path)}")
        current = self.db.docs[self.path]
        for k, v in data.items():
            current[k] = _resolve(current.get(k), v)

    async def delete(self) -> None:
        self.db.docs.pop(self.path, None)
