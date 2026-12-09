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


# --------------------------------------------------------------- step 2: platform pages

def as_admin(page, server, path="/console/platform"):
    page.goto(f"{server}/_test/login?email={ADMIN}&name=Ada Admin")
    page.goto(server + path)
    page.wait_for_selector("main .tabs")


def confirm(page, button_text):
    page.click(f"main button:text-is('{button_text}')")
    page.click("main .confirm button:text-is('Yes')")


def flashed(page, text):
    """Wait for the confirmation of *this* action (an earlier one may still be shown)."""
    page.wait_for_selector(f".flash:has-text({text!r})")


def test_platform_pages_are_for_platform_admins_only(page, server, world):
    sign_in(page, server, OA)
    for tab in ("", "/orgs", "/models"):
        page.goto(f"{server}/console/platform{tab}")
        page.wait_for_selector("main h1")
        assert page.inner_text("main h1") == "Page not found"


def test_institutions_approve_edit_suspend(page, server, world, client):
    assert client.post("/v2/orgs", json={"org_id": "newu", "name": "New University"},
                       headers=bearer("dean@newu.edu")).status_code == 201
    as_admin(page, server)
    assert "1 waiting for approval: New University" in page.inner_text("main .notice")
    row = page.locator("tr[data-org=newu]")
    assert "Pending" in row.inner_text()

    row.locator("button:text-is('Approve')").click()
    page.click("main .confirm button:text-is('Yes')")
    flashed(page, "New University: approved.")
    assert "Active" in page.locator("tr[data-org=newu]").inner_text()
    assert page.locator("main .notice").count() == 0

    page.locator("tr[data-org=newu] button:text-is('Edit')").click()
    page.fill("tr.editor input[type=number]", "50000")
    page.fill("tr.editor >> nth=0 >> input >> nth=1", "pilot")
    page.click("tr.editor button:text-is('Save')")
    flashed(page, "New University: saved.")
    cells = page.locator("tr[data-org=newu]").inner_text()
    assert "50,000" in cells and "pilot" in cells

    page.locator("tr[data-org=newu] button:text-is('Suspend')").click()
    page.click("main .confirm button:text-is('Yes')")
    flashed(page, "New University: suspended.")
    assert "Suspended" in page.locator("tr[data-org=newu]").inner_text()
    assert page.errors == []


def test_admins_add_and_remove(page, server, world):
    as_admin(page, server, "/console/platform/admins")
    assert "Set in the deployment" in page.inner_text("main table")
    page.fill("main input[type=email]", "not-an-email")
    page.click("main form button:text-is('Add')")
    assert "valid e-mail" in page.inner_text("main .status")
    page.fill("main input[type=email]", "ops@iisc.ac.in")
    page.click("main form button:text-is('Add')")
    flashed(page, "is now a platform admin")
    assert "ops@iisc.ac.in" in page.inner_text("main table")
    confirm(page, "Remove")
    flashed(page, "no longer a platform admin")
    assert "ops@iisc.ac.in" not in page.inner_text("main table")
    assert page.errors == []


def test_lms_connect_check_disable(page, server, world, monkeypatch):
    from v2.lti import jwks as lti_jwks

    async def keys(url):
        assert url == "https://moodle.iisc.ac.in/mod/lti/certs.php"
        return {"keys": [{"kid": "m1"}]}
    monkeypatch.setattr(lti_jwks, "http_fetch", keys)

    as_admin(page, server, "/console/platform/lti")
    assert "No LMS is connected yet." in page.inner_text("main")
    page.click("main details.box summary")
    assert "/v2/lti/launch" in page.inner_text("main details.box")

    form = page.locator("main form").last
    form.get_by_label("Name").fill("IISc Moodle")
    form.get_by_label("Issuer (Platform ID)").fill("https://moodle.iisc.ac.in/")
    form.get_by_label("Client ID").fill("client-123")
    form.locator("button:text-is('Fill in Moodle URLs from the issuer')").click()
    assert form.get_by_label("Public keyset URL").input_value() == "https://moodle.iisc.ac.in/mod/lti/certs.php"
    form.get_by_label("Deployment IDs").fill("1, 2")
    form.get_by_label("Institution").select_option("iisc")
    form.get_by_label("Trusted e-mail domains").fill("iisc.ac.in")
    form.locator("button:text-is('Connect')").click()
    flashed(page, "IISc Moodle: connected.")
    text = page.inner_text("main table")
    assert "IISc Moodle" in text and "client-123" in text and "IISc" in text and "iisc.ac.in" in text

    page.click("main table button:text-is('Check')")
    page.wait_for_selector("main .status.ok")
    assert "keys were fetched (1)" in page.inner_text("main .status.ok")

    page.click("main table button:text-is('Disable')")
    page.click("main .confirm button:text-is('Yes')")
    flashed(page, "IISc Moodle: disabled.")
    assert "Disabled" in page.inner_text("main table")
    assert page.errors == []


def test_models_save_failure_and_restore(page, server, world, monkeypatch):
    import model_registry

    async def probe(model, timeout_s=30.0):
        return ("gone" not in model, "404 Not Found" if "gone" in model else "ok")
    monkeypatch.setattr(model_registry, "probe_model", probe)

    as_admin(page, server, "/console/platform/models")
    tutor = page.get_by_label("tutor", exact=True)
    default = tutor.input_value()
    tutor.fill("model-gone, other")
    page.click("main button:text-is('Save')")
    page.wait_for_selector("main .status.error")
    assert "model-gone: 404 Not Found" in page.inner_text("main .status.error")
    page.errors.clear()             # the browser logs that deliberate 400

    page.get_by_label("tutor", exact=True).fill("model-new, model-backup")
    page.click("main button:text-is('Save')")
    flashed(page, "Model chains saved.")
    assert page.get_by_label("tutor", exact=True).input_value() == "model-new, model-backup"
    assert model_registry.get_registry()["tutor"] == ["model-new", "model-backup"]

    confirm(page, "Restore the defaults")
    flashed(page, "Restored the shipped model chains.")
    assert page.get_by_label("tutor", exact=True).input_value() == default
    assert page.errors == []


def test_limits_quota_and_media(page, server, world):
    as_admin(page, server, "/console/platform/limits")
    page.get_by_label("Default monthly token quota").fill("1000000")
    page.locator("main form").first.locator("button:text-is('Save')").click()
    flashed(page, "Default quota saved.")
    assert page.get_by_label("Default monthly token quota").input_value() == "1000000"

    video = page.locator("fieldset", has_text="Video").get_by_label("Largest file (MB)")
    video.fill("750")
    page.click("main button:text-is('Save media limits')")
    flashed(page, "Media limits saved.")
    assert page.locator("fieldset", has_text="Video").get_by_label("Largest file (MB)").input_value() == "750"
    confirm(page, "Restore the defaults")
    flashed(page, "Media limits restored to the defaults.")
    assert page.locator("fieldset", has_text="Video").get_by_label("Largest file (MB)").input_value() != "750"
    assert page.errors == []


def test_usage_month_picker(page, server, world):
    as_admin(page, server, "/console/platform/usage")
    assert "No model calls in" in page.inner_text("main")
    page.fill("main input[type=month]", "2026-01")
    page.dispatch_event("main input[type=month]", "change")
    page.wait_for_url("**/console/platform/usage?month=2026-01")
    page.wait_for_selector("text=No model calls in 2026-01.")
    assert page.errors == []


def test_platform_tabs_fit_a_phone(page, server, world):
    page.set_viewport_size({"width": 375, "height": 740})
    as_admin(page, server)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
