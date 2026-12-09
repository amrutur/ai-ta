"""Assignment kinds, the per-assignment tutor switch, open and due dates,
extensions and the late policy (phase 8d)."""

import datetime as dt

import pytest

from tests.v2.conftest import bearer
from tests.v2.test_submissions import grade, submit
from tests.v2.test_threads import AID, CH, PROF, STUD, STUD2, TA, ask, notebook, open_thread
from tests.v2.test_threads import setup as _setup  # noqa: F401  (autouse fixture: course + assignment)
from v2 import schedule

URL = f"/v2/courses/{CH}/assignments/{AID}"


def iso(days=0.0, hours=0.0):
    return (dt.datetime.now(dt.UTC) + dt.timedelta(days=days, hours=hours)).isoformat()


def patch(client, who=PROF, **body):
    return client.patch(URL, headers=bearer(who), json=body)


def test_quiz_refuses_the_tutor_while_a_lab_allows_it(client, llm):
    tid = open_thread(client)
    assert ask(client, tid).status_code == 200                       # a lab: tutor on
    r = patch(client, kind="quiz")
    assert r.json()["kind"] == "quiz" and r.json()["tutor"] is False
    r = ask(client, tid)
    assert r.status_code == 403 and "off for this quiz" in r.json()["detail"]
    assert ask(client, open_thread(client, who=TA), who=TA).status_code == 200    # staff can still try it
    # The instructor may turn the tutor on for a quiz; changing the kind resets it.
    assert patch(client, tutor=True).json()["tutor"] is True
    assert ask(client, tid).status_code == 200
    assert patch(client, kind="lab").json()["tutor"] is True
    assert patch(client, tutor=False).json()["tutor"] is False
    assert ask(client, tid).status_code == 403
    assert patch(client, who=TA, tutor=True).status_code == 403


def test_nothing_opens_before_the_open_date(client, llm):
    tid = open_thread(client)
    patch(client, open_at=iso(days=2))
    listed = client.get(f"/v2/courses/{CH}/assignments", headers=bearer(STUD)).json()["assignments"]
    assert listed[0]["is_open"] is False and listed[0]["open_at"]          # listed, with its date
    for r in (client.get(URL, headers=bearer(STUD)),
              client.get(f"{URL}/notebook", headers=bearer(STUD)),
              client.post(f"{URL}/threads", headers=bearer(STUD), json={"question_id": "dof"}),
              ask(client, tid),
              submit(client),
              client.post(f"{URL}/workspace", headers=bearer(STUD), json={"base_rev": 0, "cells": [], "order": []})):
        assert r.status_code == 403 and "opens on" in r.json()["detail"], r.text
    # Staff prepare it before it opens.
    assert client.get(f"{URL}/notebook", headers=bearer(TA)).status_code == 200
    patch(client, open_at=None)
    assert client.get(f"{URL}/notebook", headers=bearer(STUD)).status_code == 200


def test_refused_after_the_due_date_unless_extended(client):
    patch(client, due_at=iso(hours=-1), late_policy={"mode": "refuse"})
    r = submit(client)
    assert r.status_code == 403 and "has passed" in r.json()["detail"]
    r = client.put(f"{URL}/extensions/{STUD}", headers=bearer(PROF), json={"due_at": iso(days=1)})
    assert r.status_code == 200 and [e["email"] for e in r.json()["extensions"]] == [STUD]
    assert submit(client).status_code == 201                                 # the extension wins
    assert submit(client, who=STUD2).status_code == 403
    # Students see their own due date, never others' extensions.
    mine = client.get(URL, headers=bearer(STUD)).json()
    assert mine["my_due_at"] > mine["due_at"] and "extensions" not in mine
    other = client.get(f"/v2/courses/{CH}/assignments", headers=bearer(STUD2)).json()["assignments"][0]
    assert other["my_due_at"] == other["due_at"] and STUD not in str(other)
    assert client.get(URL, headers=bearer(TA)).json()["extensions"][0]["email"] == STUD
    # Extensions are for members, and can be taken back.
    assert client.put(f"{URL}/extensions/x@y.in", headers=bearer(PROF), json={"due_at": iso(1)}).status_code == 404
    assert client.put(f"{URL}/extensions/{STUD2}", headers=bearer(TA), json={"due_at": iso(1)}).status_code == 403
    assert client.delete(f"{URL}/extensions/{STUD}", headers=bearer(PROF)).json() == {"extensions": []}
    assert submit(client).status_code == 403


def test_late_penalty_and_cutoff(client, llm, fdb):
    patch(client, due_at=iso(days=-1.5),
          late_policy={"mode": "penalty", "penalty_percent_per_day": 10, "cutoff_days": 3})
    r = submit(client)
    assert r.status_code == 201
    late = r.json()["late"]
    assert late["penalty_percent"] == 20 and late["late_by_s"] > 86400        # two started days
    grade(client)
    g = fdb.docs[("courses", CH, "assignments", AID, "submissions", STUD)]["grade"]
    assert g["raw_total"] == 1.5 and g["total"] == 1.2 and g["late_penalty_percent"] == 20
    client.post(f"{URL}/grades/release", headers=bearer(PROF), json={"release": True})
    mine = client.get(f"{URL}/submissions/me", headers=bearer(STUD)).json()
    assert mine["late"]["penalty_percent"] == 20 and mine["grade"]["raw_total"] == 1.5
    patch(client, due_at=iso(days=-4))
    r = submit(client)
    assert r.status_code == 403 and "3 day(s)" in r.json()["detail"]
    patch(client, late_policy={"mode": "accept"})
    assert submit(client).json()["late"]["penalty_percent"] == 0            # late, recorded, no penalty


def test_practice_is_not_graded(client, llm):
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": "p1", "notebook": notebook(), "publish": True, "kind": "practice"})
    assert r.json()["kind"] == "practice" and r.json()["graded"] is False and r.json()["tutor"] is True
    base = f"/v2/courses/{CH}/assignments/p1"
    assert client.post(f"{base}/submissions", headers=bearer(STUD),
                       json={"notebook": notebook(), "client": "colab"}).status_code == 201
    assert client.post(f"{base}/grade", headers=bearer(PROF), json={}).status_code == 409
    assert client.post(f"{base}/grades/release", headers=bearer(PROF), json={"release": True}).status_code == 409


def test_reupload_keeps_kind_dates_and_extensions(client):
    patch(client, kind="quiz", due_at=iso(days=3))
    client.put(f"{URL}/extensions/{STUD}", headers=bearer(PROF), json={"due_at": iso(days=5)})
    r = client.post(f"/v2/courses/{CH}/assignments", headers=bearer(PROF),
                    json={"assignment_id": AID, "notebook": notebook(), "kind": "lab"})
    assert r.json()["kind"] == "quiz" and r.json()["due_at"] and r.json()["version"] == 2
    assert client.get(URL, headers=bearer(PROF)).json()["extensions"][0]["email"] == STUD


@pytest.mark.parametrize("body", [
    {"due_at": "2027-01-20T23:59:00"},                                        # no time zone
    {"open_at": "2027-01-20T00:00:00Z", "due_at": "2027-01-10T00:00:00Z"},    # due before open
    {"kind": "exam"},
    {"late_policy": {"mode": "penalty", "penalty_percent_per_day": 150}},
])
def test_bad_settings_are_refused(client, body):
    assert patch(client, **body).status_code == 422


def test_due_before_an_existing_open_date_is_refused(client):
    patch(client, open_at="2027-01-20T00:00:00Z")
    r = patch(client, due_at="2027-01-10T00:00:00Z")
    assert r.status_code == 422 and "after the open date" in r.json()["detail"]


def test_penalty_rounds_up_to_started_days_and_caps():
    pol = {"mode": "penalty", "penalty_percent_per_day": 30}
    assert schedule.penalty_percent(pol, 1) == 30
    assert schedule.penalty_percent(pol, 86400) == 30
    assert schedule.penalty_percent(pol, 86401) == 60
    assert schedule.penalty_percent(pol, 10 * 86400) == 100
    assert schedule.penalty_percent({"mode": "accept"}, 10 * 86400) == 0
    assert schedule.apply_penalty(5, {"penalty_percent": 100}) == 0
