"""Firestore access for v2 entities.

All v2 reads/writes go through :class:`Store` so that route handlers stay
free of collection paths, and tests can run against an in-memory fake.
Collections are documented in docs/v2/ARCHITECTURE.md §11.

Users and members are keyed by lower-cased email. A member document is
written twice: under the course (``courses/{ch}/members/{email}``) and as a
per-user index (``users/{email}/courses/{ch}``) so "my courses" is a single
collection read instead of a scan.
"""

from __future__ import annotations

import asyncio
import datetime as dt
from typing import Any

from v2 import cache

try:  # real client in production; tests use the fake's own FieldFilter / Increment
    from google.cloud.firestore_v1.base_query import FieldFilter
    from google.cloud.firestore_v1.transforms import Increment
except Exception:  # pragma: no cover - only when the SDK is absent
    FieldFilter = None  # type: ignore[assignment]
    Increment = None  # type: ignore[assignment]

ROLES = ("student", "ta", "instructor")
MEMBER_STATUSES = ("pending", "active", "removed")
ORG_ROLES = ("instructor", "org_admin")
ENROLLMENT_MODES = ("open", "approval", "lti")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def norm_email(email: str | None) -> str:
    return (email or "").strip().lower()


class Store:
    def __init__(self, db: Any, field_filter: Any = None, increment: Any = None):
        self.db = db
        self._ff = field_filter or FieldFilter
        self._inc = increment or Increment

    # -- helpers -----------------------------------------------------------

    @staticmethod
    async def _get(ref) -> dict | None:
        snap = await ref.get()
        return (snap.to_dict() or {}) if snap.exists else None

    def _where(self, coll, field: str, op: str, value: Any):
        return coll.where(filter=self._ff(field, op, value))

    async def _cached(self, kind: str, key: tuple, loader):
        hit = cache.get(self.db, kind, *key)
        if hit is cache.MISSING:
            hit = await loader()
            cache.put(self.db, kind, *key, hit)
        return hit

    # -- platform config -----------------------------------------------------

    async def get_platform_config(self) -> dict:
        return await self._get(self.db.collection("platform").document("config")) or {}

    async def get_platform_config_cached(self) -> dict:
        return dict(await self._cached("platform", (), self.get_platform_config))

    async def update_platform_config(self, fields: dict) -> None:
        """Replace each top-level field wholesale (a None value clears it)."""
        await self.db.collection("platform").document("config").set(fields, merge=list(fields))
        cache.invalidate(self.db, "platform")

    # -- users ---------------------------------------------------------------

    def _user(self, email: str):
        return self.db.collection("users").document(norm_email(email))

    async def get_user(self, email: str) -> dict | None:
        return await self._get(self._user(email))

    async def touch_user(self, email: str, name: str = "") -> None:
        """Create the user on first sight; refresh name and last_seen."""
        ref = self._user(email)
        now = utcnow()
        existing = await self._get(ref)
        data: dict[str, Any] = {"email": norm_email(email), "last_seen": now}
        if name:
            data["name"] = name
        if existing is None:
            data.update({"created_at": now, "platform_roles": []})
        await ref.set(data, merge=True)

    async def set_platform_roles(self, email: str, roles: list[str]) -> None:
        await self._user(email).set({"email": norm_email(email), "platform_roles": sorted(set(roles))}, merge=True)

    async def list_platform_admins(self) -> list[dict]:
        q = self._where(self.db.collection("users"), "platform_roles", "array_contains", "platform_admin")
        return [s.to_dict() async for s in q.stream()]

    # -- orgs ----------------------------------------------------------------

    def _org(self, org_id: str):
        return self.db.collection("orgs").document(org_id)

    async def get_org(self, org_id: str) -> dict | None:
        return await self._get(self._org(org_id))

    async def create_org(self, org_id: str, name: str, created_by: str, status: str = "pending") -> dict:
        data = {"org_id": org_id, "name": name, "status": status, "created_by": norm_email(created_by),
                "created_at": utcnow(), "plan": "default", "quota": None}
        await self._org(org_id).set(data)
        cache.invalidate(self.db, "org", org_id)
        return data

    async def update_org(self, org_id: str, fields: dict) -> None:
        await self._org(org_id).set(fields, merge=list(fields))
        cache.invalidate(self.db, "org", org_id)

    async def get_org_cached(self, org_id: str) -> dict | None:
        org = await self._cached("org", (org_id,), lambda: self.get_org(org_id))
        return dict(org) if org is not None else None

    async def list_orgs(self) -> list[dict]:
        return [s.to_dict() async for s in self.db.collection("orgs").stream()]

    async def get_org_member(self, org_id: str, email: str) -> dict | None:
        return await self._get(self._org(org_id).collection("members").document(norm_email(email)))

    async def set_org_member(self, org_id: str, email: str, role: str, status: str = "active") -> None:
        if role not in ORG_ROLES:
            raise ValueError(f"org role must be one of {ORG_ROLES}")
        now = utcnow()
        await self._org(org_id).collection("members").document(norm_email(email)).set(
            {"email": norm_email(email), "role": role, "status": status, "updated_at": now}, merge=True)
        # Per-user index, so /v2/me can list a person's orgs without scanning them all.
        await self._user(email).collection("orgs").document(org_id).set(
            {"org_id": org_id, "role": role, "status": status, "updated_at": now}, merge=True)

    async def list_user_org_index(self, email: str) -> dict[str, dict]:
        return {s.id: s.to_dict() async for s in self._user(email).collection("orgs").stream()}

    async def list_org_courses(self, org_id: str) -> list[dict]:
        q = self._where(self.db.collection("courses"), "org_id", "==", org_id)
        return [s.to_dict() async for s in q.stream()]

    async def list_org_members(self, org_id: str) -> list[dict]:
        return [s.to_dict() async for s in self._org(org_id).collection("members").stream()]

    # -- courses ---------------------------------------------------------------

    def _course(self, ch: str):
        return self.db.collection("courses").document(ch)

    async def get_course(self, ch: str) -> dict | None:
        if not ch or ch == "default_values":
            return None
        return await self._get(self._course(ch))

    async def get_course_cached(self, ch: str) -> dict | None:
        course = await self._cached("course", (ch,), lambda: self.get_course(ch))
        return dict(course) if course is not None else None

    async def create_course(self, ch: str, data: dict) -> None:
        await self._course(ch).set(data)
        cache.invalidate(self.db, "course", ch)

    async def update_course(self, ch: str, fields: dict) -> None:
        await self._course(ch).set(fields, merge=list(fields))
        cache.invalidate(self.db, "course", ch)

    # -- course join links -----------------------------------------------------

    async def get_join_code(self, code: str) -> dict | None:
        return await self._get(self.db.collection("join_codes").document(code)) if code else None

    async def set_join_code(self, code: str, ch: str) -> None:
        await self.db.collection("join_codes").document(code).set({"course_handle": ch, "created_at": utcnow()})

    async def delete_join_code(self, code: str) -> None:
        await self.db.collection("join_codes").document(code).delete()

    # -- assignments (v2) ------------------------------------------------------

    def _assignment(self, ch: str, aid: str):
        return self._course(ch).collection("assignments").document(aid)

    async def get_assignment(self, ch: str, aid: str) -> dict | None:
        return await self._get(self._assignment(ch, aid))

    async def get_assignment_cached(self, ch: str, aid: str) -> dict | None:
        """Cached assignment document. Treat as read-only: it is shared."""
        return await self._cached("assignment", (ch, aid), lambda: self.get_assignment(ch, aid))

    async def put_assignment(self, ch: str, aid: str, data: dict) -> None:
        await self._assignment(ch, aid).set(data)
        cache.invalidate(self.db, "assignment", ch, aid)

    async def update_assignment(self, ch: str, aid: str, fields: dict) -> None:
        await self._assignment(ch, aid).set(fields, merge=list(fields))
        cache.invalidate(self.db, "assignment", ch, aid)

    async def list_assignments(self, ch: str) -> list[dict]:
        return [s.to_dict() async for s in self._course(ch).collection("assignments").stream()]

    async def put_v1_notebook(self, ch: str, nb_id: str, data: dict) -> None:
        """Mirror into the v1 rubric location (courses/{ch}/Notebooks/{nb})."""
        await self._course(ch).collection("Notebooks").document(nb_id).set(data)

    async def list_courses(self) -> dict[str, dict]:
        out = {}
        async for s in self.db.collection("courses").stream():
            if s.id != "default_values":
                out[s.id] = s.to_dict() or {}
        return out

    async def legacy_student_exists(self, ch: str, email: str) -> bool:
        snap = await self._course(ch).collection("Students").document(norm_email(email)).get()
        return bool(snap.exists)

    async def get_member(self, ch: str, email: str) -> dict | None:
        return await self._get(self._course(ch).collection("members").document(norm_email(email)))

    async def set_member(self, ch: str, email: str, role: str, status: str, source: str,
                         name: str = "", extra: dict | None = None) -> dict:
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        if status not in MEMBER_STATUSES:
            raise ValueError(f"status must be one of {MEMBER_STATUSES}")
        email = norm_email(email)
        data = {"email": email, "role": role, "status": status, "source": source,
                "updated_at": utcnow(), **(extra or {})}
        if name:
            data["name"] = name
        await self._course(ch).collection("members").document(email).set(data, merge=True)
        await self._user(email).collection("courses").document(ch).set(
            {"course_handle": ch, "role": role, "status": status, "updated_at": data["updated_at"]}, merge=True)
        return data

    async def update_member(self, ch: str, email: str, fields: dict) -> None:
        await self._course(ch).collection("members").document(norm_email(email)).set(fields, merge=list(fields))

    async def list_members(self, ch: str, status: str | None = None) -> list[dict]:
        coll = self._course(ch).collection("members")
        q = self._where(coll, "status", "==", status) if status else coll
        return [s.to_dict() async for s in q.stream()]

    async def list_user_course_index(self, email: str) -> dict[str, dict]:
        return {s.id: s.to_dict() async for s in self._user(email).collection("courses").stream()}

    # -- device authorization (RFC 8628 style) ---------------------------------

    def _device(self, device_hash: str):
        return self.db.collection("device_codes").document(device_hash)

    async def create_device_code(self, device_hash: str, user_code: str, data: dict) -> None:
        await self._device(device_hash).set({**data, "user_code": user_code})
        await self.db.collection("device_user_codes").document(user_code).set(
            {"device_hash": device_hash, "expires_at": data["expires_at"]})

    async def get_device_code(self, device_hash: str) -> dict | None:
        return await self._get(self._device(device_hash))

    async def device_hash_for_user_code(self, user_code: str) -> str | None:
        d = await self._get(self.db.collection("device_user_codes").document(user_code))
        return d.get("device_hash") if d else None

    async def user_code_exists(self, user_code: str) -> bool:
        return await self.device_hash_for_user_code(user_code) is not None

    async def update_device_code(self, device_hash: str, fields: dict) -> None:
        await self._device(device_hash).set(fields, merge=list(fields))

    # -- LTI 1.3 (ARCHITECTURE §7) ---------------------------------------------

    def _lti(self, coll: str, key: str):
        return self.db.collection(f"lti_{coll}").document(key)

    async def get_lti_registration(self, reg_id: str) -> dict | None:
        return await self._get(self._lti("registrations", reg_id))

    async def list_lti_registrations(self, issuer: str | None = None) -> list[dict]:
        coll = self.db.collection("lti_registrations")
        q = self._where(coll, "issuer", "==", issuer) if issuer else coll
        return [s.to_dict() async for s in q.stream()]

    async def put_lti_registration(self, reg_id: str, data: dict) -> None:
        await self._lti("registrations", reg_id).set(data)

    async def update_lti_registration(self, reg_id: str, fields: dict) -> None:
        await self._lti("registrations", reg_id).set(fields, merge=list(fields))

    async def get_lti_context(self, key: str) -> dict | None:
        return await self._get(self._lti("contexts", key))

    async def put_lti_context(self, key: str, data: dict) -> None:
        await self._lti("contexts", key).set(data, merge=True)

    async def list_lti_contexts(self, ch: str) -> list[dict]:
        q = self._where(self.db.collection("lti_contexts"), "course_handle", "==", ch)
        return [{**s.to_dict(), "key": s.id} async for s in q.stream()]

    async def get_lti_user(self, key: str) -> dict | None:
        return await self._get(self._lti("users", key))

    async def put_lti_user(self, key: str, data: dict) -> None:
        await self._lti("users", key).set(data, merge=True)

    async def put_lti_state(self, state: str, data: dict) -> None:
        await self._lti("states", state).set(data)

    async def pop_lti_state(self, state: str) -> dict | None:
        ref = self._lti("states", state)
        doc = await self._get(ref)
        if doc is not None:
            await ref.delete()
        return doc

    async def claim_lti_nonce(self, key: str, expires_at: dt.datetime) -> bool:
        """Record a launch nonce; False when it was already used (atomic create)."""
        try:
            await self._lti("nonces", key).create({"expires_at": expires_at})
        except Exception as e:  # google.api_core.exceptions.AlreadyExists / Conflict
            if type(e).__name__ in ("AlreadyExists", "Conflict"):
                return False
            raise
        return True

    # -- threads and turns (ARCHITECTURE §9.1) ---------------------------------

    def _thread(self, tid: str):
        return self.db.collection("threads").document(tid)

    async def get_thread(self, tid: str) -> dict | None:
        return await self._get(self._thread(tid))

    async def create_thread(self, tid: str, data: dict) -> None:
        await self._thread(tid).set(data)

    async def update_thread(self, tid: str, fields: dict) -> None:
        await self._thread(tid).set(fields, merge=list(fields))

    async def list_threads(self, ch: str, aid: str, student: str | None = None) -> list[dict]:
        q = self._where(self.db.collection("threads"), "course_handle", "==", ch)
        q = q.where(filter=self._ff("assignment_id", "==", aid))
        if student:
            q = q.where(filter=self._ff("student", "==", norm_email(student)))
        return [s.to_dict() async for s in q.stream()]

    @staticmethod
    def turn_id(n: int) -> str:
        return f"{n:06d}"  # zero-padded so document-id order is turn order

    async def put_turn(self, tid: str, n: int, data: dict) -> None:
        await self._thread(tid).collection("turns").document(self.turn_id(n)).set({**data, "n": n})

    async def update_turn(self, tid: str, n: int, fields: dict) -> None:
        await self._thread(tid).collection("turns").document(self.turn_id(n)).set(fields, merge=list(fields))

    async def list_turns(self, tid: str) -> list[dict]:
        turns = [s.to_dict() async for s in self._thread(tid).collection("turns").stream()]
        return sorted(turns, key=lambda t: t.get("n", 0))

    async def recent_turns(self, tid: str, n: int) -> list[dict]:
        """The last *n* turns, oldest first: one bounded query, not the whole thread."""
        q = self._thread(tid).collection("turns").order_by("n", direction="DESCENDING").limit(n)
        return sorted([s.to_dict() async for s in q.stream()], key=lambda t: t.get("n", 0))

    # -- interaction log (ARCHITECTURE §14) --------------------------------------

    async def log_event(self, data: dict) -> None:
        await self.db.collection("interaction_events").add({"ts": utcnow(), **data})

    # -- usage ledger (ARCHITECTURE §10) ---------------------------------------

    async def record_usage(self, event: dict, org_key: str, day: str, month: str) -> None:
        """Append a usage event and bump the daily and monthly rollups.

        ``event`` carries course_handle, purpose and token counts. Rollups use
        Firestore increments so concurrent requests do not lose updates.
        """
        await self.db.collection("usage_events").add(event)
        inc = self._inc
        tokens = {k: inc(int(event.get(k) or 0))
                  for k in ("input_tokens", "output_tokens", "cached_tokens", "total_tokens")}
        ch = event.get("course_handle") or "_none"
        purpose = event.get("purpose") or "other"
        rollup = {
            **tokens, "calls": inc(1), "org_id": org_key,
            "by_course": {ch: {"total_tokens": inc(int(event.get("total_tokens") or 0)), "calls": inc(1)}},
            "by_purpose": {purpose: {"total_tokens": inc(int(event.get("total_tokens") or 0)), "calls": inc(1)}},
            "updated_at": utcnow(),
        }
        await self.db.collection("usage_daily").document(f"{org_key}_{day}").set(
            {**rollup, "date": day}, merge=True)
        await self.db.collection("usage_monthly").document(f"{org_key}_{month}").set(
            {**rollup, "month": month}, merge=True)

    async def get_usage_month(self, org_key: str, month: str) -> dict | None:
        return await self._get(self.db.collection("usage_monthly").document(f"{org_key}_{month}"))

    async def list_usage_month(self, month: str) -> list[dict]:
        q = self._where(self.db.collection("usage_monthly"), "month", "==", month)
        return [s.to_dict() async for s in q.stream()]

    # -- submissions -------------------------------------------------------------

    def _submission(self, ch: str, aid: str, email: str):
        return self._assignment(ch, aid).collection("submissions").document(norm_email(email))

    async def get_submission(self, ch: str, aid: str, email: str) -> dict | None:
        return await self._get(self._submission(ch, aid, email))

    async def put_submission(self, ch: str, aid: str, email: str, data: dict) -> None:
        await self._submission(ch, aid, email).set(data)

    async def update_submission(self, ch: str, aid: str, email: str, fields: dict) -> None:
        await self._submission(ch, aid, email).set(fields, merge=list(fields))

    async def list_submissions(self, ch: str, aid: str) -> list[dict]:
        return [s.to_dict() async for s in self._assignment(ch, aid).collection("submissions").stream()]

    async def add_grade_audit(self, ch: str, aid: str, email: str, entry: dict) -> None:
        await self._submission(ch, aid, email).collection("grade_audit").add(entry)

    async def list_grade_audit(self, ch: str, aid: str, email: str) -> list[dict]:
        rows = [s.to_dict() async for s in self._submission(ch, aid, email).collection("grade_audit").stream()]
        return sorted(rows, key=lambda r: r.get("at") or 0)

    # -- regrade requests (ARCHITECTURE §9.6) ------------------------------------

    def _regrade(self, ch: str, rid: str):
        return self._course(ch).collection("regrade_requests").document(rid)

    async def create_regrade_request(self, ch: str, rid: str, data: dict) -> bool:
        """False when a request with this id exists (atomic create)."""
        try:
            await self._regrade(ch, rid).create(data)
        except Exception as e:  # google.api_core.exceptions.AlreadyExists / Conflict
            if type(e).__name__ in ("AlreadyExists", "Conflict"):
                return False
            raise
        return True

    async def get_regrade_request(self, ch: str, rid: str) -> dict | None:
        return await self._get(self._regrade(ch, rid))

    async def update_regrade_request(self, ch: str, rid: str, fields: dict) -> None:
        await self._regrade(ch, rid).set(fields, merge=list(fields))

    async def list_regrade_requests(self, ch: str, assignment_id: str | None = None,
                                    student: str | None = None, status: str | None = None) -> list[dict]:
        q = self._course(ch).collection("regrade_requests")
        for field, value in (("assignment_id", assignment_id), ("student", norm_email(student) if student else None),
                             ("status", status)):
            if value is not None:
                q = self._where(q, field, "==", value)
        return [{**s.to_dict(), "id": s.id} async for s in q.stream()]

    async def put_v1_marks(self, ch: str, email: str, nb_id: str, data: dict) -> None:
        """Mirror a grade into v1's marks location so v1 dashboards show it.

        Only the Notebooks sub-document is written: creating
        ``Students/{email}`` would make the student an implicit v1 member.
        """
        ref = self._course(ch).collection("Students").document(norm_email(email)) \
            .collection("Notebooks").document(nb_id)
        await ref.set(data, merge=list(data))

    # -- stamped student notebook and workspaces (ARCHITECTURE §15.2) ----------

    def _release(self, ch: str, aid: str):
        return self._assignment(ch, aid).collection("release").document("current")

    async def put_release(self, ch: str, aid: str, data: dict) -> None:
        await self._release(ch, aid).set(data)
        cache.invalidate(self.db, "release", ch, aid)

    async def get_release(self, ch: str, aid: str) -> dict | None:
        return await self._get(self._release(ch, aid))

    # -- explicit context caches and shared per-question context (§15.5) ------

    async def get_llm_cache(self, key: str) -> dict | None:
        return await self._cached("llm_cache", (key,), lambda: self._get(self.db.collection("llm_caches").document(key)))

    async def put_llm_cache(self, key: str, doc: dict) -> None:
        await self.db.collection("llm_caches").document(key).set(doc)
        cache.invalidate(self.db, "llm_cache", key)

    def _question_context(self, ch: str, aid: str, qid: str):
        return self._assignment(ch, aid).collection("question_context").document(qid)

    async def get_question_context(self, ch: str, aid: str, qid: str) -> dict | None:
        return await self._cached("question_context", (ch, aid, qid),
                                  lambda: self._get(self._question_context(ch, aid, qid)))

    async def put_question_context(self, ch: str, aid: str, qid: str, doc: dict) -> None:
        await self._question_context(ch, aid, qid).set(doc)
        cache.invalidate(self.db, "question_context", ch, aid, qid)

    async def get_release_cached(self, ch: str, aid: str) -> dict | None:
        return await self._cached("release", (ch, aid), lambda: self.get_release(ch, aid))

    # -- blobs (ARCHITECTURE §15.3) --------------------------------------------

    def _blob(self, ch: str, sha: str):
        return self._course(ch).collection("blobs").document(sha)

    async def get_blob(self, ch: str, sha: str) -> dict | None:
        return await self._get(self._blob(ch, sha))

    async def get_blobs(self, ch: str, shas: list[str]) -> dict[str, dict]:
        docs = await asyncio.gather(*(self.get_blob(ch, s) for s in shas))
        return {s: d for s, d in zip(shas, docs, strict=True) if d is not None}

    async def put_blob(self, ch: str, sha: str, data: dict) -> None:
        await self._blob(ch, sha).set(data)

    async def update_blob(self, ch: str, sha: str, fields: dict) -> None:
        await self._blob(ch, sha).set(fields, merge=list(fields))

    async def add_course_storage(self, ch: str, nbytes: int) -> None:
        await self.update_course(ch, {"storage_bytes": self._inc(nbytes)})

    def _workspace(self, ch: str, aid: str, email: str):
        return self._course(ch).collection("workspaces").document(f"{aid}__{norm_email(email)}")

    async def get_workspace(self, ch: str, aid: str, email: str) -> dict | None:
        return await self._get(self._workspace(ch, aid, email))

    async def put_workspace(self, ch: str, aid: str, email: str, data: dict) -> None:
        await self._workspace(ch, aid, email).set(data)

    async def put_cell_contents(self, ch: str, aid: str, email: str, contents: dict[str, dict]) -> None:
        """Content-addressed cell contents: one document per distinct sha256."""
        coll = self._workspace(ch, aid, email).collection("contents")
        for sha, data in contents.items():
            await coll.document(sha).set(data)

    async def get_cell_contents(self, ch: str, aid: str, email: str, shas: list[str]) -> dict[str, dict]:
        coll = self._workspace(ch, aid, email).collection("contents")
        docs = await asyncio.gather(*(self._get(coll.document(s)) for s in shas))
        return {s: d for s, d in zip(shas, docs, strict=True) if d is not None}
