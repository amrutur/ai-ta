"""Browser tests for the console (phase 8): a real browser against the app on the in-memory store.

Skipped unless Playwright is installed (CI installs it in its own job):

    pip install playwright && playwright install chromium
    pytest tests/v2/test_console_browser.py

Set AITA_BROWSER_CHANNEL=chrome to use an installed Chrome instead of
Playwright's Chromium.
"""

import os
import socket
import threading
import time

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
import uvicorn  # noqa: E402
from fastapi.responses import HTMLResponse  # noqa: E402

from tests.v2.conftest import ADMIN, bearer  # noqa: E402

PROF, OA, STUDENT, NEWBIE = "prof@iisc.ac.in", "head@iisc.ac.in", "stu@iisc.ac.in", "new@iisc.ac.in"


@pytest.fixture
def server(app):
    @app.get("/login")              # stands in for Google sign-in
    async def _login_page():
        return HTMLResponse('<!doctype html><title>Sign in</title><link rel="icon" href="data:,">'
                            "<h1>Sign in with Google</h1>")

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(5)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(channel=os.environ.get("AITA_BROWSER_CHANNEL") or None)
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context()
    pg = ctx.new_page()
    pg.errors = []
    # Errors in the console, except the favicon the browser asks for on the JSON test-login URL.
    pg.on("console", lambda m: m.type == "error" and "favicon.ico" not in m.location.get("url", "")
          and pg.errors.append(f"{m.text} ({m.location.get('url')})"))
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))
    yield pg
    ctx.close()


@pytest.fixture
def world(client):
    """An active org with an admin and an instructor, a course with a TA,
    an active student and a pending one, and a course name that tries HTML."""
    assert client.post("/v2/orgs", json={"org_id": "iisc", "name": "IISc"}, headers=bearer(OA)).status_code == 201
    assert client.patch("/v2/platform/orgs/iisc", json={"status": "active"}, headers=bearer(ADMIN)).status_code == 200
    client.post("/v2/orgs/iisc/join", headers=bearer(PROF))
    client.put(f"/v2/orgs/iisc/members/{PROF}", json={"role": "instructor", "status": "active"}, headers=bearer(OA))
    r = client.post("/v2/orgs/iisc/courses", headers=bearer(PROF, "Prof"),
                    json={"term_id": "2027-Jan", "course_id": "CP260", "course_name": "Perception",
                          "enrollment_mode": "approval"})
    ch = r.json()["course_handle"]
    r2 = client.post("/v2/orgs/iisc/courses", headers=bearer(PROF, "Prof"),
                     json={"term_id": "2027-Jan", "course_id": "XSS",
                           "course_name": '<img src=x onerror="window.pwned=1">'})
    ch2 = r2.json()["course_handle"]
    client.post(f"/v2/courses/{ch}/enroll", headers=bearer(STUDENT))
    client.put(f"/v2/courses/{ch}/members/{STUDENT}", json={"role": "student", "status": "active"},
               headers=bearer(PROF))
    client.post(f"/v2/courses/{ch2}/enroll", headers=bearer(STUDENT))          # stays pending
    return {"ch": ch, "ch2": ch2}


def sign_in(page, server, email, name="Test User"):
    page.goto(f"{server}/_test/login?email={email}&name={name}")
    page.goto(f"{server}/console")
    page.wait_for_selector("main h1")


def test_signed_out_goes_to_sign_in(page, server):
    page.goto(f"{server}/console/courses/x")
    assert "/login?next=%2Fconsole%2Fcourses%2Fx" in page.url


def test_newcomer_sees_how_to_get_started(page, server):
    sign_in(page, server, NEWBIE, "New Person")
    assert page.inner_text("main h1") == "Welcome, New"
    text = page.inner_text("main")
    assert "You aren't in any course yet" in text and "join link" in text
    assert page.inner_text("#who") == f"New Person ({NEWBIE})"
    page.click("text=Sign out")
    assert "Signed out" in page.inner_text("h1")
    page.goto(f"{server}/console")
    assert "/login" in page.url
    assert page.errors == []


def test_home_shows_a_section_per_role(page, server, world):
    sign_in(page, server, STUDENT, "Stu Dent")
    headings = page.locator("main h2").all_inner_texts()
    assert headings == ["Your courses"]
    cards = page.locator(".card").all_inner_texts()
    assert any("Perception" in c for c in cards)
    assert any("Waiting for the instructor" in c for c in cards)       # the pending one
    # The HTML in the course name is shown as text, never run.
    assert page.locator("main img").count() == 0
    assert page.evaluate("window.pwned") is None
    assert page.errors == []


def test_instructor_and_admin_sections(page, server, world):
    sign_in(page, server, PROF, "Prof Essor")
    assert page.locator("main h2").all_inner_texts() == ["Your institutions", "Courses you teach"]
    assert "Instructor" in page.inner_text(".card >> nth=0")

    page.goto(f"{server}/_test/login?email={ADMIN}&name=Admin")
    page.goto(f"{server}/console")
    page.wait_for_selector("main h2")
    assert page.locator("main h2").first.inner_text() == "Platform"
    assert page.errors == []


def test_navigation_back_and_unknown_pages(page, server, world):
    sign_in(page, server, STUDENT)
    page.click(".card:has-text('Perception')")
    page.wait_for_url(f"**/console/courses/{world['ch']}")
    assert page.inner_text("main h1") == "Perception"
    assert page.inner_text("#crumbs") == "Perception"
    assert page.title() == "Perception · AI-TA"
    page.go_back()
    page.wait_for_selector("main h2")
    assert page.url.endswith("/console")

    page.goto(f"{server}/console/courses/{world['ch2']}")       # pending: told to wait
    page.wait_for_selector("main .notice")
    assert "waiting for the instructor" in page.inner_text("main")
    for path in ("/console/no/such/page", "/console/courses/someone-elses", "/console/platform"):
        page.goto(server + path)
        page.wait_for_selector("main h1")
        assert page.inner_text("main h1") == "Page not found", path
    assert page.errors == []


def test_error_state_and_retry(page, server, world):
    page.goto(f"{server}/_test/login?email={STUDENT}")
    page.route("**/v2/me", lambda route: route.fulfill(status=500, json={"detail": "Firestore is down."}))
    page.goto(f"{server}/console")
    page.wait_for_selector(".error")
    assert "Firestore is down." in page.inner_text(".error")
    page.unroute("**/v2/me")
    page.click("text=Try again")
    page.wait_for_selector("main h2")
    assert page.locator(".error").count() == 0


def test_phone_width_has_no_sideways_scroll(page, server, world):
    page.set_viewport_size({"width": 375, "height": 740})
    sign_in(page, server, PROF, "Prof Essor With A Rather Long Name")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
