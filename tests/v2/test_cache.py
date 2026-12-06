"""In-process TTL cache."""

import asyncio

import platform_config
from v2 import cache


def test_ttl_and_isolation(monkeypatch, store, fdb):
    fdb.seed("courses/c1", {"course_name": "A"})
    assert asyncio.run(store.get_course_cached("c1"))["course_name"] == "A"
    fdb.docs[("courses", "c1")]["course_name"] = "B"
    assert asyncio.run(store.get_course_cached("c1"))["course_name"] == "A"
    t = [1000.0]
    monkeypatch.setattr(cache.time, "monotonic", lambda: t[0])
    cache.put(store.db, "course", "c1", {"course_name": "A"})
    t[0] += platform_config.get().cache.ttl_s["course"] + 1
    assert asyncio.run(store.get_course_cached("c1"))["course_name"] == "B"
    # Another database never sees these entries.
    from tests.v2.fake_firestore import FakeFirestore, FieldFilter, Increment
    from v2.store import Store
    other = Store(FakeFirestore(), FieldFilter, Increment)
    assert asyncio.run(other.get_course_cached("c1")) is None


def test_returned_dicts_are_copies(store, fdb):
    fdb.seed("courses/c1", {"course_name": "A"})
    asyncio.run(store.get_course_cached("c1"))["course_name"] = "mutated"
    assert asyncio.run(store.get_course_cached("c1"))["course_name"] == "A"


def test_missing_course_is_cached_as_none(store, fdb):
    assert asyncio.run(store.get_course_cached("nope")) is None
    reads = fdb.reads
    assert asyncio.run(store.get_course_cached("nope")) is None
    assert fdb.reads == reads


def test_parsed_assignment_keyed_by_version():
    doc = {"version": 1, "updated_at": "t1",
           "assignment": {"format": "legacy", "questions": [{"id": "1", "points": 1, "prompt": "p"}]}}
    a1 = cache.parsed_assignment("c", "a", doc)
    assert cache.parsed_assignment("c", "a", doc) is a1
    doc2 = {**doc, "version": 2, "assignment": {**doc["assignment"], "title": "new"}}
    assert cache.parsed_assignment("c", "a", doc2).title == "new"
