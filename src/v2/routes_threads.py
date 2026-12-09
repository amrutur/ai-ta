"""Tutor threads (ARCHITECTURE §9.1–9.2).

A thread is one conversation of one student about one question (or about the
assignment in general). Clients open a thread, then POST messages to it; the
reply streams back as NDJSON:

    {"type": "start", "thread_id": ..., "turn": n[, "workspace_rev": r]}
    {"type": "heartbeat"}                       while waiting for the model
    {"type": "delta", "text": "..."}            reply text, in order
    {"type": "done", "turn": n+1, "model": ..., "notice": ...}
    {"type": "error", "detail": "..."}          public message; nothing stored

Checks that can fail (membership, publication, tutor switched off, rate
limit, quota, a reply already in progress) run before the stream starts, so
they return real HTTP status codes.

After ``done`` the hidden assessment (§14) runs, then the turn is updated
and one ``interaction_events`` record is written. That work is shielded from
client disconnects.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import time

from aita_format import Assignment
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse

from platform_config import get as cfg
from v2 import cache, policy, processor, schedule, tutor, usage, workspace
from v2.authz import (
    CourseAccess,
    Principal,
    current_principal,
    get_store,
    require_course_role,
    resolve_course_access,
)
from v2.blobstore import BlobStorage, get_blob_storage
from v2.llm import LLM, Retriever, Usage, get_llm, get_retriever
from v2.routes_blobs import can_read, limits_for
from v2.schemas import ThreadOpen, TutorMessage
from v2.store import Store, utcnow

router = APIRouter(tags=["v2 tutor"])

_STAFF = ("ta", "instructor")

# thread_id -> monotonic start time of the reply being generated (per process).
_busy: dict[str, float] = {}


def thread_id_for(ch: str, aid: str, qid: str | None, email: str) -> str:
    """Deterministic, so 'open thread' is idempotent without a query."""
    raw = "\n".join([ch, aid, qid or "", email])
    return "t_" + hashlib.sha256(raw.encode()).hexdigest()[:24]


def _aware(t: dt.datetime) -> dt.datetime:
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


def _nd(obj: dict) -> str:
    return json.dumps(obj, default=str) + "\n"


async def _access(store: Store, principal: Principal, ch: str, course: dict) -> CourseAccess:
    if principal.platform_admin:
        return CourseAccess(ch, "instructor", "active", "admin", via_admin=True)
    access = await resolve_course_access(store, principal.email, ch, course)
    if access.status == "pending":
        raise HTTPException(403, "Your enrollment in this course is awaiting instructor approval.")
    if not access.active:
        raise HTTPException(403, "You are not enrolled in this course.")
    return access


async def _assignment_for(store: Store, ch: str, aid: str, staff: bool) -> dict:
    doc = await store.get_assignment(ch, aid)
    if doc is None or (not staff and doc.get("status") not in ("published", "closed")):
        raise HTTPException(404, f"Assignment '{aid}' not found.")
    schedule.check_open(doc, staff)
    return doc


def _thread_view(thread: dict, turns: list[dict], staff: bool) -> dict:
    hidden = () if staff else ("assessment", "assessment_error", "usage")
    return {
        **{k: thread.get(k) for k in ("thread_id", "course_handle", "assignment_id", "question_id",
                                      "student", "created_at", "last_turn_at", "turn_count")},
        "turns": [{k: v for k, v in t.items() if k not in hidden} for t in turns],
    }


# ---------------------------------------------------------------------------
# Open / list / read
# ---------------------------------------------------------------------------

@router.post("/courses/{course_handle}/assignments/{assignment_id}/threads")
async def open_thread(course_handle: str, assignment_id: str, body: ThreadOpen,
                      access: CourseAccess = Depends(require_course_role("student")),
                      principal: Principal = Depends(current_principal),
                      store: Store = Depends(get_store)):
    staff = access.role in _STAFF
    doc = await _assignment_for(store, course_handle, assignment_id, staff)
    qid = body.question_id
    if qid is not None:
        q = Assignment.from_dict(doc["assignment"]).question(qid)
        if q is None:
            raise HTTPException(404, f"Question '{qid}' not found in assignment '{assignment_id}'.")
        qid = q.id
    tid = thread_id_for(course_handle, assignment_id, qid, principal.email)
    thread = await store.get_thread(tid)
    if thread is None:
        course = await store.get_course(course_handle) or {}
        thread = {
            "thread_id": tid, "course_handle": course_handle, "org_id": usage.org_key(course),
            "assignment_id": assignment_id, "question_id": qid, "student": principal.email,
            "created_at": utcnow(), "last_turn_at": None, "turn_count": 0,
        }
        await store.create_thread(tid, thread)
    return _thread_view(thread, await store.list_turns(tid), staff)


@router.get("/courses/{course_handle}/assignments/{assignment_id}/threads")
async def list_threads(course_handle: str, assignment_id: str, student: str | None = None,
                       access: CourseAccess = Depends(require_course_role("student")),
                       principal: Principal = Depends(current_principal),
                       store: Store = Depends(get_store)):
    staff = access.role in _STAFF
    if not staff:
        student = principal.email
    threads = await store.list_threads(course_handle, assignment_id, student)
    keys = ("thread_id", "question_id", "student", "turn_count", "last_turn_at")
    return {"threads": sorted(({k: t.get(k) for k in keys} for t in threads),
                              key=lambda t: (t["student"], t["question_id"] or ""))}


@router.get("/threads/{thread_id}")
async def get_thread(thread_id: str, principal: Principal = Depends(current_principal),
                     store: Store = Depends(get_store)):
    thread = await store.get_thread(thread_id)
    if thread is None:
        raise HTTPException(404, "Thread not found.")
    ch = thread["course_handle"]
    access = await _access(store, principal, ch, await store.get_course(ch) or {})
    staff = access.role in _STAFF
    if not staff and thread["student"] != principal.email:
        raise HTTPException(404, "Thread not found.")
    return _thread_view(thread, await store.list_turns(thread_id), staff)


@router.get("/courses/{course_handle}/assignments/{assignment_id}/next")
async def next_activity(course_handle: str, assignment_id: str,
                        _: CourseAccess = Depends(require_course_role("student")),
                        principal: Principal = Depends(current_principal),
                        store: Store = Depends(get_store)):
    act = await policy.next_activity(store, course_handle, assignment_id, principal.email)
    return {"activity": act.__dict__ if act else None}


# ---------------------------------------------------------------------------
# Post a message (streaming)
# ---------------------------------------------------------------------------

def _check_rate_limit(course: dict, ch: str, email: str) -> None:
    limit = course.get("student_rate_limit")
    if not limit:
        return
    from rate_limiter import student_rate_limiter
    window = course.get("student_rate_limit_window") or cfg().tutor.rate_limit_window_s
    if not student_rate_limiter.check_and_record(ch, email, int(limit), int(window)):
        raise HTTPException(429, f"You have reached the limit of {limit} tutor requests per "
                                 f"{int(window) // 60} minutes for this course. Please try again later.")


def _claim(tid: str) -> None:
    started = _busy.get(tid)
    if started is not None and time.monotonic() - started < cfg().tutor.busy_timeout_s:
        raise HTTPException(409, "The tutor is still answering your previous message in this thread.")
    _busy[tid] = time.monotonic()


async def _with_heartbeat(agen, interval: float):
    """Yield items from *agen*; yield None whenever *interval* passes without one."""
    it = agen.__aiter__()
    nxt = asyncio.ensure_future(it.__anext__())
    try:
        while True:
            done, _ = await asyncio.wait({nxt}, timeout=interval)
            if not done:
                yield None
                continue
            try:
                item = nxt.result()
            except StopAsyncIteration:
                return
            yield item
            nxt = asyncio.ensure_future(it.__anext__())
    finally:
        if not nxt.done():
            nxt.cancel()


def _public_error(exc: BaseException) -> str:
    from agent_service import public_error_message
    return public_error_message(exc)


async def _resolve_blobs(store: Store, storage: BlobStorage, course: dict, ch: str, shas: list[str],
                         email: str, staff: bool) -> list[dict]:
    """``[{"sha256", "kind", "name", "note", "parts"}]``: what the model is
    shown of each blob (``processor.model_parts``; Vertex reads the bucket)."""
    if not shas:
        return []
    metas, limits = await asyncio.gather(store.get_blobs(ch, shas), limits_for(store, course))
    out = []
    for s in shas:
        m = metas.get(s)
        if not can_read(m, email, staff):
            raise HTTPException(404, f"Attachment {s[:12]}... not found; upload it via blobs:check first.")
        parts, note = processor.model_parts(m, storage, course, ch, limits)
        out.append({"sha256": s, "kind": m["kind"], "name": m.get("name") or "", "note": note, "parts": parts})
    return out


@router.post("/threads/{thread_id}/messages")
async def post_message(thread_id: str, body: TutorMessage,
                       principal: Principal = Depends(current_principal),
                       store: Store = Depends(get_store),
                       llm: LLM = Depends(get_llm),
                       retriever: Retriever = Depends(get_retriever),
                       storage: BlobStorage = Depends(get_blob_storage)):
    # Reads: thread, then {course, assignment} in parallel (cached), then
    # {membership, quota} in parallel (fresh). See ARCHITECTURE §15.6.
    thread = await store.get_thread(thread_id)
    if thread is None or thread["student"] != principal.email:
        raise HTTPException(404, "Thread not found.")
    ch, aid, qid = thread["course_handle"], thread["assignment_id"], thread.get("question_id")
    course, doc = await asyncio.gather(store.get_course_cached(ch), store.get_assignment_cached(ch, aid))
    if course is None:
        raise HTTPException(404, f"Course '{ch}' not found.")
    access, quota = await asyncio.gather(_access(store, principal, ch, course), usage.quota_status(store, course))
    staff = access.role in _STAFF
    if doc is None or (not staff and doc.get("status") not in ("published", "closed")):
        raise HTTPException(404, f"Assignment '{aid}' not found.")
    assignment = cache.parsed_assignment(ch, aid, doc)
    question = assignment.question(qid) if qid else None
    if qid and question is None:
        raise HTTPException(409, "This question no longer exists in the assignment.")

    if not staff:
        if course.get("isactive_tutor") is False:
            raise HTTPException(503, "The tutor is turned off for this course.")
        schedule.check_open(doc, staff)
        schedule.check_tutor(doc, staff)
        if quota.exhausted:
            raise HTTPException(402, usage.QUOTA_EXHAUSTED_MESSAGE)
        _check_rate_limit(course, ch, principal.email)

    # Where the student's answer comes from, in order of preference: a
    # workspace sync in this message, the stored workspace, an uploaded
    # notebook, the thread's last snapshot (ARCHITECTURE §15.2).
    snapshot = tutor.Snapshot.from_doc(thread.get("last_snapshot"))
    new_snapshot = False
    prior: list[tuple[str, str]] = []
    ws = None
    if body.workspace is not None:
        ws = await workspace.load(store, ch, aid, principal.email)
        ws = await workspace.apply_sync(store, ch, aid, principal.email, ws, body.workspace)
    elif body.notebook is None:
        ws = await store.get_workspace(ch, aid, principal.email)
    if ws is not None and question is not None:
        answers = await workspace.answers(store, ch, aid, principal.email, ws)
        snapshot = tutor.snapshot_from_workspace(answers, question.id, ws["rev"])
        prior = tutor.prior_answers(assignment, question, answers)
        new_snapshot = True
        # Like the notebook path, the model sees the answer's most recent image.
        media = await _resolve_blobs(store, storage, course, ch, snapshot.blobs, principal.email, staff)
        images = [m["parts"] for m in media if m["kind"] == "image" and m["parts"]]
        snapshot.media = images[-1] if images else []
    elif body.notebook is not None and question is not None:
        try:
            snapshot = tutor.snapshot_from_notebook(body.notebook, assignment, question.id)
            new_snapshot = True
        except Exception as e:  # noqa: BLE001
            raise HTTPException(422, f"Could not read the notebook: {type(e).__name__}") from None

    attachments = []
    if body.attachments:
        limit = (await limits_for(store, course)).max_attachments_per_message
        if len(body.attachments) > limit:
            raise HTTPException(422, f"At most {limit} attachments per message.")
        attachments = await _resolve_blobs(store, storage, course, ch, body.attachments, principal.email, staff)

    _claim(thread_id)
    n = int(thread.get("turn_count") or 0) + 1
    ctx = _TurnContext(store, llm, retriever, principal.email, course, ch, aid, thread, assignment,
                       question, snapshot, new_snapshot, body, n, staff, quota, prior, attachments, storage)
    if body.workspace is not None:
        ctx.workspace_rev = ws["rev"]  # the client's next sync builds on it
    return StreamingResponse(ctx.run(), media_type="application/x-ndjson")



class _TurnContext:
    """State of one tutor turn; ``run`` is the NDJSON stream body."""

    def __init__(self, store, llm, retriever, email, course, ch, aid, thread, assignment, question,
                 snapshot, new_snapshot, body, n, staff, quota, prior=None, attachments=None, storage=None):
        self.store, self.llm, self.retriever = store, llm, retriever
        self.thread = thread
        self.email, self.course, self.ch, self.aid, self.tid = email, course, ch, aid, thread["thread_id"]
        self.assignment, self.question = assignment, question
        self.snapshot, self.new_snapshot, self.prior = snapshot, new_snapshot, prior or []
        self.attachments = attachments or []
        self.storage = storage
        self.body, self.n, self.staff, self.quota = body, n, staff, quota
        self.workspace_rev: int | None = None

    def _event_base(self) -> dict:
        return {"org_id": usage.org_key(self.course), "course_handle": self.ch, "assignment_id": self.aid,
                "question_id": self.question.id if self.question else None, "student": self.email,
                "thread_id": self.tid, "client": self.body.client}

    async def run(self):
        try:
            start = {"type": "start", "thread_id": self.tid, "turn": self.n}
            if self.workspace_rev is not None:
                start["workspace_rev"] = self.workspace_rev
            yield _nd(start)
            reply, model, use = "", None, None
            try:
                turns, rag, figures = await asyncio.gather(
                    self.store.recent_turns(self.tid, cfg().tutor.history_turns),
                    self._question_rag(),
                    self._figures(),
                )
                system, prefix, messages = tutor.build_tutor_request(
                    self.course, self.assignment, self.question, turns, self.snapshot, self.body.message, rag,
                    self.prior, self.attachments, figures)
                stream = self.llm.stream("tutor", system, messages, preferred=self.course.get("ai_model") or None,
                                         prefix=prefix, cache_label=self._cache_label())
                async for ev in _with_heartbeat(stream, cfg().tutor.heartbeat_s):
                    if ev is None:
                        yield _nd({"type": "heartbeat"})
                        continue
                    if ev.cache and ev.cache.get("created"):
                        await self._record_cache(ev.cache)
                    model = ev.model or model
                    use = ev.usage or use
                    if ev.text:
                        reply += ev.text
                        yield _nd({"type": "delta", "text": ev.text})
                if not reply.strip():
                    raise RuntimeError("empty reply from model")
            except Exception as e:  # noqa: BLE001
                logging.error("Tutor turn failed thread=%s: %s", self.tid, e)
                yield _nd({"type": "error", "detail": _public_error(e)})
                await self.store.log_event({**self._event_base(), "type": "tutor_error",
                                            "message": self.body.message, "error": type(e).__name__})
                return

            await self._save_turns(reply, model, use)
            done = {"type": "done", "turn": self.n + 1, "model": model}
            if self.staff and self.quota.notice():
                done["notice"] = self.quota.notice()
            yield _nd(done)
            try:
                await asyncio.shield(asyncio.ensure_future(self._assess_and_log(reply, model, use)))
            except asyncio.CancelledError:
                pass  # client went away; the shielded task still finishes
        finally:
            _busy.pop(self.tid, None)

    def _qkey(self) -> str:
        return self.question.id if self.question else "_general"

    def _cache_label(self) -> str:
        return f"{self.ch}/{self.aid}/{self._qkey()}"

    async def _question_rag(self) -> str:
        """Course material for the question, shared by every student on it.

        Retrieved once per question (not per message or per student) and
        refreshed daily, so the prompt prefix is identical across turns and
        students: one context cache serves them all (ARCHITECTURE §15.5).
        """
        query = tutor.rag_query(self.assignment, self.question)
        qsha = hashlib.sha256(query.encode()).hexdigest()
        doc = await self.store.get_question_context(self.ch, self.aid, self._qkey())
        if doc and doc.get("query_sha256") == qsha and doc.get("rag_at") is not None and \
                utcnow() - _aware(doc["rag_at"]) < dt.timedelta(hours=cfg().tutor.rag_refresh_hours):
            return doc.get("rag") or ""
        rag = (await self.retriever(self.ch, query) or "")[:cfg().tutor.rag_chars]
        await self.store.put_question_context(self.ch, self.aid, self._qkey(),
                                              {"rag": rag, "rag_at": utcnow(), "query_sha256": qsha})
        return rag

    async def _figures(self) -> list[dict]:
        """Model parts for the question's instructor images (from the release)."""
        if self.question is None:
            return []
        rel = await self.store.get_release_cached(self.ch, self.aid)
        shas = list(dict.fromkeys(((rel or {}).get("media") or {}).get(self.question.id, [])))
        shas = shas[:cfg().tutor.max_images]
        if not shas:
            return []
        metas, limits = await asyncio.gather(self.store.get_blobs(self.ch, shas), limits_for(self.store, self.course))
        parts: list[dict] = []
        for s in shas:
            if metas.get(s):
                parts += processor.model_parts(metas[s], self.storage, self.course, self.ch, limits)[0]
        return parts

    async def _record_cache(self, info: dict) -> None:
        """Creating a context cache bills its tokens once as input (storage is billed hourly)."""
        await usage.record(self.store, course=self.course, course_handle=self.ch, user=self.email,
                           purpose="context_cache", role="tutor", model=info.get("model"),
                           usage=Usage(input_tokens=int(info.get("tokens") or 0)), thread_id=self.tid)

    async def _save_turns(self, reply: str, model: str | None, use: Usage | None) -> None:
        now = utcnow()
        student_turn = {"role": "student", "text": self.body.message, "created_at": now,
                        "client": self.body.client}
        if self.snapshot is not None:
            student_turn["snapshot"] = self.snapshot.to_doc()
        if self.attachments:
            student_turn["attachments"] = [{k: a[k] for k in ("sha256", "kind", "name")} for a in self.attachments]
        await self.store.put_turn(self.tid, self.n, student_turn)
        await self.store.put_turn(self.tid, self.n + 1, {
            "role": "tutor", "text": reply, "created_at": utcnow(), "model": model,
            "usage": (use or Usage()).to_dict(),
        })
        fields = {"turn_count": self.n + 1, "last_turn_at": now}
        if self.new_snapshot:
            fields["last_snapshot"] = self.snapshot.to_doc()
        await self.store.update_thread(self.tid, fields)
        await usage.record(self.store, course=self.course, course_handle=self.ch, user=self.email,
                           purpose="tutor", role="tutor", model=model, usage=use, thread_id=self.tid)

    async def _assess_and_log(self, reply: str, model: str | None, use: Usage | None) -> None:
        assessment, err = None, None
        if self.course.get("assessment_enabled", cfg().tutor.assessment_enabled):
            try:
                c = await self.llm.generate(
                    "utility", tutor.ASSESSMENT_SYSTEM,
                    tutor.assessment_request(self.question, self.snapshot, self.body.message, reply),
                    json_schema=tutor.ASSESSMENT_SCHEMA)
                await usage.record(self.store, course=self.course, course_handle=self.ch, user=self.email,
                                   purpose="assessment", role="utility", model=c.model, usage=c.usage,
                                   thread_id=self.tid)
                assessment = tutor.parse_assessment(
                    c.text, self.question.objectives if self.question else [])
                await self.store.update_turn(self.tid, self.n + 1, {"assessment": assessment})
            except Exception as e:  # noqa: BLE001
                err = f"{type(e).__name__}: {e}"[:300]
                logging.warning("Assessment failed thread=%s turn=%d: %s", self.tid, self.n + 1, err)
                await self.store.update_turn(self.tid, self.n + 1, {"assessment_error": err})
        await self.store.log_event({
            **self._event_base(), "type": "tutor_turn", "turn": self.n + 1,
            "message": self.body.message,
            "snapshot": self.snapshot.to_doc() if self.snapshot else None,
            "reply_chars": len(reply), "model": model, "usage": (use or Usage()).to_dict(),
            "assessment": assessment, "assessment_error": err,
        })
