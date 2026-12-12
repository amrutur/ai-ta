"""Browser tests for the console (phase 8): a real browser against the app on the in-memory store.

Skipped unless Playwright is installed (CI installs it in its own job):

    pip install playwright && playwright install chromium
    pytest tests/v2/test_console_browser.py

Set AITA_BROWSER_CHANNEL=chrome to use an installed Chrome instead of
Playwright's Chromium.
"""

import datetime as dt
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
    assert headings == ["Your courses", "Join a course"]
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

def test_course_environment_and_student_setup(page, server, world, client):
    upload(client, world["ch"])
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/settings"))
    form = page.locator("main form[data-environment]")
    form.get_by_label("Kernel name").fill("cp260")
    form.get_by_label("Shown as").fill("CP260 (2027)")
    form.get_by_label("Contents").fill("name: cp260\ndependencies:\n  - numpy\n")
    form.get_by_label("Setup instructions").fill("https://github.com/org/starter")
    form.locator("#env-colab").check()
    form.get_by_label("Colab packages").fill("filterpy>=1.4.5\nnumpy; rm -rf /")
    page.click("main button:text-is('Save environment')")
    page.wait_for_selector("main .status:has-text('not a package name')")
    page.errors.clear()                                   # the deliberate 422
    form.get_by_label("Colab packages").fill("filterpy>=1.4.5")
    page.click("main button:text-is('Save environment')")
    flashed(page, "Environment saved.")
    nb = client.get(f"/v2/courses/{world['ch']}/assignments/hw1/notebook", headers=bearer(STUDENT)).json()
    assert nb["metadata"]["kernelspec"]["name"] == "cp260" and nb["cells"][0]["id"] == "aita-setup"

    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world))
    page.wait_for_selector("main h2:text-is('Setting up')")
    cmds = page.inner_text("main pre.commands")
    assert "conda env create -f environment.yml" in cmds and "conda activate cp260" in cmds
    assert '--name cp260 --display-name "CP260 (2027)"' in cmds
    assert page.locator("main a:text-is('the setup instructions')").get_attribute("href") == "https://github.com/org/starter"
    with page.expect_download() as d:
        page.click("main a:text-is('Download environment.yml')")
    assert d.value.suggested_filename == "environment.yml"
    assert "Google Colab" in page.inner_text("main")
    assert page.errors == []

    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/settings"))
    confirm(page, "Remove")
    flashed(page, "Environment removed.")
    assert client.get(f"/v2/courses/{world['ch']}", headers=bearer(PROF)).json()["environment"] is None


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


# --------------------------------------------------------------- step 3: institution pages

def test_register_an_institution(page, server, world):
    sign_in(page, server, "dean@newu.edu", "Dean")
    page.click("main a:text-is('register your institution')")
    page.wait_for_url("**/console/orgs/new")
    page.get_by_label("Institution name").fill("New University")
    assert page.get_by_label("Short name").input_value() == "new-university"
    page.click("main button:text-is('Register')")
    page.wait_for_url("**/console/orgs/new-university")
    flashed(page, "waits for the platform's approval")
    assert "waiting for approval" in page.inner_text("main .notice")
    # Taken short names are refused with the server's message.
    page.goto(f"{server}/console/orgs/new")
    page.get_by_label("Institution name").fill("IISc again")
    page.get_by_label("Short name").fill("iisc")
    page.click("main button:text-is('Register')")
    page.wait_for_selector("main .status:has-text('already exists')")
    page.errors.clear()                                  # the deliberate 409


def test_instructor_joins_and_is_approved(page, server, world, client):
    sign_in(page, server, "lec@iisc.ac.in", "Lec Turer")
    page.goto(f"{server}/console/orgs/iisc/join")
    page.wait_for_selector("main h1:text-is('Join IISc')")
    page.click("main button:text-is('Ask to join')")
    flashed(page, "Request sent.")
    assert "waiting for its administrator" in page.inner_text("main .notice")

    sign_in(page, server, OA, "Head")
    page.click(".card:has-text('IISc')")
    page.wait_for_url("**/console/orgs/iisc")
    assert "/console/orgs/iisc/join" in page.inner_text("main code.copyable")
    row = page.locator("tr[data-member='lec@iisc.ac.in']")
    row.locator("button:text-is('Approve')").click()
    flashed(page, "lec@iisc.ac.in approved.")
    assert client.get("/v2/me", headers=bearer("lec@iisc.ac.in")).json()["orgs"][0]["status"] == "active"
    assert page.errors == []


def test_decline_and_ask_again(page, server, world, client):
    client.post("/v2/orgs/iisc/join", headers=bearer("x@gmail.com"))
    as_oa = bearer(OA)
    sign_in(page, server, OA)
    page.goto(f"{server}/console/orgs/iisc/instructors")
    row = page.locator("tr[data-member='x@gmail.com']")
    assert "Outside your domains" not in row.inner_text()           # no domains set yet
    confirm(page, "Decline")
    flashed(page, "request declined")
    assert page.locator("tr[data-member='x@gmail.com']").count() == 0
    # Declined people may ask again.
    assert client.post("/v2/orgs/iisc/join", headers=bearer("x@gmail.com")).json()["status"] == "pending"
    assert client.get("/v2/orgs/iisc/members", headers=as_oa).status_code == 200


def test_add_promote_remove(page, server, world):
    sign_in(page, server, OA)
    page.goto(f"{server}/console/orgs/iisc/instructors")
    page.get_by_label("E-mail").fill("ta@iisc.ac.in")
    page.click("main form button:text-is('Add')")
    flashed(page, "ta@iisc.ac.in added as instructor.")
    row = page.locator(f"tr[data-member='{PROF}']")
    row.locator("button:text-is('Make administrator')").click()
    row.locator(".confirm button:text-is('Yes')").click()
    flashed(page, f"{PROF} is now an administrator.")
    assert "Administrator" in page.locator(f"tr[data-member='{PROF}']").inner_text()
    row = page.locator("tr[data-member='ta@iisc.ac.in']")
    row.locator("button:text-is('Remove')").click()
    row.locator(".confirm button:text-is('Yes')").click()
    flashed(page, "ta@iisc.ac.in removed.")
    assert page.locator("tr[data-member='ta@iisc.ac.in']").count() == 0
    # The admin's own row cannot be changed.
    assert page.locator(f"tr[data-member='{OA}'] button").count() == 0
    assert page.errors == []


def test_courses_and_usage(page, server, world, client, store):
    import asyncio
    from concurrent.futures import ThreadPoolExecutor

    from v2 import usage
    event = {"course_handle": world["ch"], "purpose": "tutor", "total_tokens": 900}
    with ThreadPoolExecutor(1) as pool:        # Playwright's loop owns this thread
        pool.submit(asyncio.run, store.record_usage(event, "iisc", usage.day_key(), usage.month_key())).result()
    client.patch("/v2/platform/orgs/iisc", json={"quota": {"monthly_tokens": 1000}}, headers=bearer(ADMIN))
    sign_in(page, server, OA)
    page.goto(f"{server}/console/orgs/iisc/courses")
    page.wait_for_selector("main table")
    assert "Perception" in page.inner_text("main table") and "Prof" in page.inner_text("main table")
    page.click("main .tabs a:text-is('Usage')")
    page.wait_for_selector("main .meter")
    assert "900 tokens" in page.inner_text("main .box") and "1,000" in page.inner_text("main .box")
    assert page.locator(".meter .fill.warn").evaluate("e => e.style.width") == "90%"
    assert "Perception" in page.inner_text("main table >> nth=0")
    assert "Tutor" in page.inner_text("main table >> nth=1")
    assert page.errors == []


def test_policies_save_and_limit_check(page, server, world, client):
    sign_in(page, server, OA)
    page.goto(f"{server}/console/orgs/iisc/policies")
    page.get_by_label("Who can join a new course").select_option("open")
    page.get_by_label("Turn the tutor on in new courses").uncheck()
    page.get_by_label("Institution e-mail domains").fill("iisc.ac.in")
    page.locator("fieldset", has_text="Video").get_by_label("Largest file (MB)").fill("50")
    page.click("main button:text-is('Save policies')")
    flashed(page, "Policies saved.")
    org = client.get("/v2/orgs/iisc", headers=bearer(OA)).json()
    assert org["policies"]["course_defaults"] == {"enrollment_mode": "open", "isactive_tutor": False}
    assert org["media_limits"]["video"]["max_mb"] == 50
    assert page.locator("fieldset", has_text="Video").get_by_label("Largest file (MB)").input_value() == "50"
    # New courses follow the defaults.
    r = client.post("/v2/orgs/iisc/courses", headers=bearer(PROF),
                    json={"term_id": "2027-Jan", "course_id": "CP261", "course_name": "More"})
    assert r.json()["enrollment_mode"] == "open" and r.json()["isactive_tutor"] is False
    # Above the platform's limit: refused with the reason.
    page.locator("fieldset", has_text="Video").get_by_label("Largest file (MB)").fill("100000")
    page.evaluate("document.querySelectorAll('main input[type=number]').forEach(i => i.removeAttribute('max'))")
    page.click("main button:text-is('Save policies')")
    page.wait_for_selector("main .status:has-text('only be lower')")
    page.errors.clear()                                  # the deliberate 422


def test_institution_page_access(page, server, world, client):
    sign_in(page, server, PROF)
    page.goto(f"{server}/console/orgs/iisc")
    page.wait_for_selector("main h1")
    assert "You are an instructor here" in page.inner_text("main")
    assert page.locator("main .tabs").count() == 0
    sign_in(page, server, STUDENT)
    for path in ("/console/orgs/iisc", "/console/orgs/iisc/policies", "/console/orgs/nope/join"):
        page.goto(server + path)
        page.wait_for_selector("main h1")
        assert page.inner_text("main h1") == "Page not found", path
    page.goto(f"{server}/console/orgs/iisc/join")          # students may still see the join page
    page.wait_for_selector("main h1:text-is('Join IISc')")
    assert page.errors == [] or all("404" in e for e in page.errors)


# --------------------------------------------------------------- step 4: course pages

def course_url(server, world, tail=""):
    return f"{server}/console/courses/{world['ch']}{tail}"


def upload(client, ch, aid="hw1", publish=True):
    from tests.v2.test_threads import notebook
    r = client.post(f"/v2/courses/{ch}/assignments", headers=bearer(PROF),
                    json={"assignment_id": aid, "notebook": notebook(), "publish": publish, "title": "Rigid bodies"})
    assert r.status_code == 201, r.text


def test_create_course_and_students_join(page, server, world, client):
    sign_in(page, server, PROF, "Prof Essor")
    page.click(".card:has-text('New course')")
    page.wait_for_url("**/console/courses/new")
    page.get_by_label("Course code").fill("CP261")
    page.get_by_label("Term").fill("2027-jan")
    page.get_by_label("Course name").fill("Estimation")
    page.click("main button:text-is('Create course')")
    page.wait_for_url("**/console/courses/*cp261")
    handle = page.url.rsplit("/", 1)[1]
    flashed(page, "Estimation is created.")
    page.click("main .tabs a:text-is('Members')")
    page.click("main button:text-is('Create a join link')")
    flashed(page, "Join link created.")
    url = page.inner_text("main code.copyable")
    assert "/console/join/" in url

    sign_in(page, server, NEWBIE, "New Student")
    page.goto(url)
    page.wait_for_selector("main h1:text-is('Estimation')")
    assert "IISc" in page.inner_text("main dl")
    page.click("main button:text-is('Ask to join')")
    flashed(page, "Request sent.")
    assert "waiting for the instructor" in page.inner_text("main .notice")

    sign_in(page, server, PROF)
    page.goto(f"{server}/console/courses/{handle}/members")
    page.locator(f"tr[data-member='{NEWBIE}'] button:text-is('Approve')").click()
    flashed(page, f"{NEWBIE} approved.")
    # Turned off, the link tells students so.
    confirm(page, "Turn off")
    flashed(page, "Join link turned off.")
    sign_in(page, server, "late@iisc.ac.in")
    page.goto(url)
    page.wait_for_selector("main .notice")
    assert "turned off" in page.inner_text("main .notice")
    page.goto(f"{server}/console/join/not-a-code")
    page.wait_for_selector("main .notice")
    assert "not valid" in page.inner_text("main .notice")
    page.errors.clear()                                   # the deliberate 404


def test_description_links_and_announcements(page, server, world):
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/settings"))
    page.get_by_label("Description").fill("# Welcome\nLabs use **phones**. [Bad](javascript:alert(1)) and https://example.edu/notes")
    page.get_by_label("Links").fill("Syllabus | https://example.edu/syllabus")
    page.click("main button:text-is('Save settings')")
    flashed(page, "Settings saved.")
    page.click("main .tabs a:text-is('Overview')")
    page.wait_for_selector("main .prose h3:text-is('Welcome')")
    assert page.locator("main .prose strong").inner_text() == "phones"
    hrefs = page.locator("main a[target=_blank]").evaluate_all("els => els.map(e => e.getAttribute('href'))")
    assert "https://example.edu/syllabus" in hrefs and "https://example.edu/notes" in hrefs
    assert not any(h.startswith("javascript") for h in hrefs)
    page.get_by_label("New announcement").fill("Lab 1 is **out**.")
    page.click("main button:text-is('Post')")
    flashed(page, "Announcement posted.")

    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world))
    page.wait_for_selector("main .announcements")
    assert "Lab 1 is out." in page.inner_text("main .announcements")
    assert page.locator("main .tabs").count() == 0                     # students: overview only
    assert page.locator("main button:text-is('Delete')").count() == 0
    page.goto(course_url(server, world, "/members"))
    page.wait_for_selector("main h1")
    assert page.inner_text("main h1") == "Page not found"
    assert page.errors == []


def test_upload_publish_grade_release(page, server, world, client, llm):
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/assignments"))
    import json as _json

    from tests.v2.test_threads import notebook
    page.set_input_files("#upload-file", files=[{"name": "lab1.ipynb", "mimeType": "application/json",
                                                  "buffer": _json.dumps(notebook()).encode()}])
    assert page.locator("form[data-upload]").get_by_label("Assignment id").input_value() == "lab1"
    page.click("main button:text-is('Upload')")
    flashed(page, "uploaded (version 1, 2 questions, 5 points")
    row = page.locator("tr[data-assignment=lab1]")
    assert "Draft" in row.inner_text()
    row.locator("button:text-is('Publish')").click()
    row.locator(".confirm button:text-is('Yes')").click()
    flashed(page, "is published.")

    r = client.post(f"/v2/courses/{world['ch']}/assignments/lab1/submissions", headers=bearer(STUDENT),
                    json={"notebook": notebook(dof_answer="Six.", jac_answer=""), "client": "jupyterlab"})
    assert r.status_code == 201, r.text
    page.click("tr[data-assignment=lab1] a")
    page.wait_for_selector("main .tabs a:text-is('Submissions')")
    assert "1 of 1 student submitted" in page.inner_text("main")
    page.click("main button:text-is('Grade 1 new submission')")
    flashed(page, "Grading finished: 1 graded")
    assert "/ 5" in page.locator(f"tr[data-student='{STUDENT}']").inner_text()
    confirm(page, "Release grades")
    flashed(page, "1 grades released to students.")
    mine = client.get(f"/v2/courses/{world['ch']}/assignments/lab1/submissions/me", headers=bearer(STUDENT)).json()
    assert mine["grade"]["max"] == 5

    page.click(f"tr[data-student='{STUDENT}'] a")
    page.wait_for_selector("main section[data-question=dof]")
    assert "Six." in page.inner_text("main section[data-question=dof]")
    page.go_back()
    page.click("main .tabs a:text-is('Questions')")
    page.wait_for_selector("main section[data-question=jac]")
    assert "Define the manipulator Jacobian." in page.inner_text("main")
    href = page.locator("main a:text-is(\"Download the students' notebook\")").get_attribute("href")
    nb = client.get(href, headers=bearer(PROF)).json()
    assert nb["metadata"]["aita"]["assignment_id"] == "lab1"
    assert page.errors == []


def test_members_roles_and_roster(page, server, world):
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/members"))
    page.locator(f"tr[data-member='{STUDENT}'] button:text-is('Make TA')").click()
    flashed(page, f"{STUDENT} is now a teaching assistant.")
    page.click("main summary:text-is('Import a roster')")
    page.get_by_label("Roster (CSV)").fill("name,email\nAsha Rao,asha@iisc.ac.in\nBad Row,not-an-email\n")
    page.click("main button:text-is('Import')")
    flashed(page, "Roster imported: 1 added")
    assert "Asha Rao" in page.locator("tr[data-member='asha@iisc.ac.in']").inner_text()
    row = page.locator("tr[data-member='asha@iisc.ac.in']")
    row.locator("button:text-is('Remove')").click()
    row.locator(".confirm button:text-is('Yes')").click()
    flashed(page, "asha@iisc.ac.in removed.")
    assert page.locator(f"tr[data-member='{PROF}'] button").count() == 0

    # The new TA sees staff tabs, but no settings and no instructor actions.
    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world))
    page.wait_for_selector("main .tabs")
    assert page.locator("main .tabs a").all_inner_texts() == ["Overview", "Assignments", "Regrades", "Members"]
    page.click("main .tabs a:text-is('Members')")
    page.wait_for_selector("main table")
    assert page.locator("main button:text-is('Remove')").count() == 0
    assert page.locator("main form").count() == 0
    assert page.errors == []


def test_conversations(page, server, world, client, llm):
    upload(client, world["ch"])
    base = f"/v2/courses/{world['ch']}/assignments/hw1"
    tid = client.post(f"{base}/threads", headers=bearer(STUDENT), json={"question_id": "dof"}).json()["thread_id"]
    r = client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUDENT),
                    json={"message": "Is it <b>six</b>?", "client": "jupyterlab"})
    assert r.status_code == 200
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/assignments/hw1/conversations"))
    page.click(f"main a:text-is('{STUDENT}')")
    page.wait_for_selector("main .turn.tutor")
    assert "Is it <b>six</b>?" in page.inner_text("main .turn.student")       # shown as text
    assert page.locator("main .turn.student b").count() == 0
    assert page.errors == []


def test_course_pages_fit_a_phone(page, server, world):
    page.set_viewport_size({"width": 375, "height": 740})
    sign_in(page, server, PROF)
    for tail in ("", "/members", "/settings", "/assignments"):
        page.goto(course_url(server, world, tail))
        page.wait_for_selector("main .tabs")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), tail


# --------------------------------------------------------------- step 5: student pages

def released_grade(client, ch):
    """hw1 published, the student's submission graded and released."""
    from tests.v2.test_threads import notebook
    upload(client, ch)
    base = f"/v2/courses/{ch}/assignments/hw1"
    r = client.post(f"{base}/submissions", headers=bearer(STUDENT),
                    json={"notebook": notebook(dof_answer="Six.", jac_answer=""), "client": "colab"})
    assert r.status_code == 201, r.text
    assert client.post(f"{base}/grade", headers=bearer(PROF), json={}).status_code == 200
    assert client.post(f"{base}/grades/release", headers=bearer(PROF), json={"release": True}).status_code == 200


def test_student_sees_assignments_grade_and_feedback(page, server, world, client, llm):
    released_grade(client, world["ch"])
    upload(client, world["ch"], aid="draft1", publish=False)
    base = f"/v2/courses/{world['ch']}/assignments/hw1"
    tid = client.post(f"{base}/threads", headers=bearer(STUDENT), json={"question_id": "dof"}).json()["thread_id"]
    client.post(f"/v2/threads/{tid}/messages", headers=bearer(STUDENT), json={"message": "Is it six?", "client": "colab"})

    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world))
    row = page.locator("tr[data-assignment=hw1]")
    assert "1.5 / 5" in row.inner_text() and "Open" in row.inner_text()
    assert page.locator("tr[data-assignment=draft1]").count() == 0          # drafts are hidden
    row.locator("a").click()
    page.wait_for_selector("main h1:has-text('Rigid bodies')")
    assert "Grade: 1.5 / 5." in page.inner_text("main [data-work]")
    jac = page.inner_text("main section[data-question=jac]")
    assert "0 / 3" in jac and "No answer submitted." in jac
    assert "Solution" not in page.inner_text("main") and "rubric" not in page.inner_text("main").lower()

    # The notebook download is the stamped student notebook.
    href = page.locator("main a:text-is('Download the notebook')").get_attribute("href")
    nb = page.request.get(f"{server}{href}").json()
    assert nb["metadata"]["aita"]["assignment_id"] == "hw1"
    assert page.locator("main a[href='https://colab.research.google.com/']").count() == 1

    # Their own conversation, without staff notes.
    page.click("main a:text-is('dof')")
    page.wait_for_selector("main .turn.tutor")
    assert page.inner_text("main h1") == "Question dof: your conversation with the tutor"
    assert "You" in page.inner_text("main .turn.student") and page.locator("main details").count() == 0

    # A draft, and someone else's page, are not there.
    page.goto(course_url(server, world, "/assignments/draft1"))
    page.wait_for_selector("main h1:text-is('Page not found')")
    page.goto(course_url(server, world, "/assignments/hw1/submissions"))
    page.wait_for_selector("main h1:text-is('Page not found')")
    page.errors.clear()                                   # the deliberate 404s


def test_regrade_request_from_student_to_staff_and_back(page, server, world, client, llm):
    released_grade(client, world["ch"])
    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world, "/assignments/hw1"))
    dof = page.locator("main section[data-question=dof]")
    dof.locator("summary:text-is('Ask for a regrade')").click()
    dof.get_by_label("Why should the mark change?").fill("I named all six: three translations and three rotations.")
    dof.locator("button:text-is('Send the request')").click()
    flashed(page, "Your regrade request is sent")
    assert "Waiting" in page.inner_text("main section[data-question=dof]")
    assert page.locator("main section[data-question=dof] summary:text-is('Ask for a regrade')").count() == 0

    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/regrades"))
    row = page.locator("main tr[data-request]")
    assert STUDENT in row.inner_text() and "Waiting" in row.inner_text()
    row.locator("a").click()
    box = page.locator("main section.regrade")
    box.wait_for()
    assert "three rotations" in box.inner_text()
    box.get_by_label("New marks (out of 2)").fill("2")
    box.get_by_label("Note to the student").fill("Agreed: all six are there.")
    box.locator("button:text-is('Accept')").click()
    flashed(page, "Accepted: 2 / 2. Released to the student.")
    assert "Regrade request" in page.inner_text("main tr[data-audit]")

    # A change by hand to another question waits for the next release.
    jac = page.locator("main section[data-question=jac]")
    jac.locator("summary:text-is('Change the marks')").click()
    jac.get_by_label("Marks (out of 3)").fill("1")
    jac.get_by_label("Reason (staff only)").fill("The blank cell had the answer in a comment.")
    jac.locator("button:text-is('Save')").click()
    flashed(page, "Question jac: 1 / 3")
    assert "Changed since release" in page.inner_text("main") and "The student sees 2 / 5" in page.inner_text("main")
    assert "The AI grader gave 0 / 3" in page.inner_text("main section[data-question=jac]")
    page.goto(course_url(server, world, "/assignments/hw1"))
    assert "Changed since release" in page.locator(f"tr[data-student='{STUDENT}']").inner_text()

    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world, "/assignments/hw1"))
    page.wait_for_selector("main section[data-question=dof] [data-my-request]")
    dof = page.inner_text("main section[data-question=dof]")
    assert "2 / 2" in dof and "Accepted" in dof and "Agreed: all six are there." in dof
    assert "0 / 3" in page.inner_text("main section[data-question=jac]")    # not released yet
    assert page.errors == []


def test_connect_key_signs_in_a_notebook(page, server, world, client):
    upload(client, world["ch"])
    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world, "/assignments/hw1"))
    page.click("main button:text-is('Get a connect key')")
    key = page.locator("main code[data-key]").inner_text()
    assert "works once" in page.inner_text("main .connect-key")
    tok = client.post("/v2/auth/token", data={"device_code": key})
    assert tok.status_code == 200 and tok.json()["email"] == STUDENT
    assert page.errors == []


def test_closed_assignment_keeps_the_grade(page, server, world, client, llm):
    released_grade(client, world["ch"])
    client.patch(f"/v2/courses/{world['ch']}/assignments/hw1", headers=bearer(PROF), json={"status": "closed"})
    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world, "/assignments/hw1"))
    page.wait_for_selector("main [data-work]")
    assert "Closed" in page.inner_text("main h1") and "1.5 / 5" in page.inner_text("main [data-work]")
    assert page.locator("main button:text-is('Get a connect key')").count() == 0
    assert "no longer submit" in page.inner_text("main")
    assert page.errors == []


def test_one_course_student_lands_on_it_and_can_join_another(page, server, world, client):
    client.put(f"/v2/courses/{world['ch']}/members/{NEWBIE}", json={"role": "student", "status": "active"},
               headers=bearer(PROF))
    code = client.post(f"/v2/courses/{world['ch2']}/join-link", json={"enabled": True}, headers=bearer(PROF)).json()["code"]
    page.goto(f"{server}/_test/login?email={NEWBIE}&name=New")
    page.goto(f"{server}/console")
    page.wait_for_url(f"**/console/courses/{world['ch']}")
    page.wait_for_selector("main h1:text-is('Perception')")
    page.click("header .brand")                           # home itself stays reachable
    page.wait_for_selector("main h2:text-is('Join a course')")
    page.get_by_label("Join a course").fill("not a link")
    page.click("main button:text-is('Continue')")
    assert "not a join link" in page.inner_text("main .status")
    page.get_by_label("Join a course").fill(f"{server}/console/join/{code}")
    page.click("main button:text-is('Continue')")
    page.wait_for_url(f"**/console/join/{code}")
    page.wait_for_selector("main button:text-is('Ask to join')")
    assert page.errors == []


def test_student_pages_fit_a_phone(page, server, world, client, llm):
    released_grade(client, world["ch"])
    page.set_viewport_size({"width": 375, "height": 740})
    sign_in(page, server, STUDENT)
    for tail, ready in (("", "main tr[data-assignment=hw1]"), ("/assignments/hw1", "main [data-work]")):
        page.goto(course_url(server, world, tail))
        page.wait_for_selector(ready)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), tail


# --------------------------------------------------------------- 8d: kinds and dates

def test_instructor_sets_kind_dates_late_rule_and_extensions(page, server, world, client):
    upload(client, world["ch"])
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/assignments/hw1/settings"))
    page.get_by_label("Kind").select_option("quiz")
    page.get_by_label("Due", exact=True).fill("2030-01-20T23:59")
    page.get_by_label("Late work").select_option("penalty")
    page.get_by_label("Penalty per started day (%)").fill("10")
    page.get_by_label("Refuse after (days late)").fill("3")
    page.click("main button:text-is('Save')")
    flashed(page, "Saved.")
    sched = page.inner_text("main [data-schedule]")
    assert "Tutor off" in sched and "due" in sched and "Quiz" in page.inner_text("main h1")
    a = client.get(f"/v2/courses/{world['ch']}/assignments/hw1", headers=bearer(PROF)).json()
    assert a["kind"] == "quiz" and a["tutor"] is False and a["due_at"].startswith("2030-01-2")
    assert a["late_policy"] == {"mode": "penalty", "penalty_percent_per_day": 10.0, "cutoff_days": 3.0}
    # The tutor can be turned back on for this quiz.
    page.get_by_label("Tutor").select_option("on")
    page.click("main button:text-is('Save')")
    page.wait_for_selector("main [data-schedule]:has-text('Tutor on')")

    page.get_by_label("Student", exact=True).select_option(STUDENT)
    page.get_by_label("New due date").fill("2030-01-25T23:59")
    page.click("main button:text-is('Give extension')")
    flashed(page, f"Extension given to {STUDENT}.")
    row = page.locator(f"tr[data-extension='{STUDENT}']")
    row.locator("button:text-is('Remove')").click()
    row.locator(".confirm button:text-is('Yes')").click()
    flashed(page, f"Extension for {STUDENT} removed.")
    assert page.locator("tr[data-extension]").count() == 0

    # TAs see the schedule but no settings tab.
    client.put(f"/v2/courses/{world['ch']}/members/ta2@iisc.ac.in", json={"role": "ta", "status": "active"},
               headers=bearer(PROF))
    sign_in(page, server, "ta2@iisc.ac.in")
    page.goto(course_url(server, world, "/assignments/hw1"))
    page.wait_for_selector("main [data-schedule]")
    assert "Settings" not in page.locator("main .tabs a").all_inner_texts()
    assert page.errors == []


def test_student_sees_quiz_dates_and_late_work(page, server, world, client, llm):
    ch = world["ch"]
    upload(client, ch)
    upload(client, ch, aid="later")
    past = (dt.datetime.now(dt.UTC) - dt.timedelta(hours=30)).isoformat()
    future = (dt.datetime.now(dt.UTC) + dt.timedelta(days=3)).isoformat()
    prof = bearer(PROF)
    client.patch(f"/v2/courses/{ch}/assignments/hw1", headers=prof, json={
        "kind": "quiz", "due_at": past, "late_policy": {"mode": "penalty", "penalty_percent_per_day": 10}})
    client.patch(f"/v2/courses/{ch}/assignments/later", headers=prof, json={"open_at": future})
    from tests.v2.test_threads import notebook
    r = client.post(f"/v2/courses/{ch}/assignments/hw1/submissions", headers=bearer(STUDENT),
                    json={"notebook": notebook(dof_answer="Six.", jac_answer=""), "client": "colab"})
    assert r.json()["late"]["penalty_percent"] == 20

    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world))
    later = page.locator("tr[data-assignment=later]")
    assert "Opens" in later.inner_text()
    hw = page.locator("tr[data-assignment=hw1]")
    assert "Quiz" in hw.inner_text() and "Late 1 day" in hw.inner_text() and "−20%" in hw.inner_text()
    hw.locator("a").click()
    page.wait_for_selector("main [data-tutor-off]")
    assert "tutor is off for this quiz" in page.inner_text("main [data-tutor-off]")
    assert "loses 10% per started day" in page.inner_text("main [data-dates]")
    page.goto(course_url(server, world, "/assignments/later"))
    page.wait_for_selector("main .notice")
    assert "opens on" in page.inner_text("main .notice")
    assert page.locator("main a:text-is('Download the notebook')").count() == 0

    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/assignments/hw1"))
    assert "−20%" in page.locator(f"tr[data-student='{STUDENT}']").inner_text()
    assert page.errors == []


@pytest.fixture
def gh(app):
    import httpx

    from tests.v2.test_projects import FakeGitHub
    from v2 import project
    fake = FakeGitHub()
    gh_client = project.GitHub(transport=httpx.MockTransport(fake.handler))
    app.dependency_overrides[project.get_github] = lambda: gh_client
    return fake


def test_instructor_creates_a_project_reviews_and_marks_it(page, server, world, client, llm, gh):
    from tests.v2.test_projects import PDF, REVIEW
    ch = world["ch"]
    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/assignments"))
    page.click("main summary:text-is('Create a project')")
    form = page.locator("form[data-project-form]")
    form.get_by_label("Assignment id").fill("final")
    form.get_by_label("Title").fill("Lane detection")
    form.get_by_label("Brief").fill("Find the lanes in dashcam video.")
    assert form.locator("[data-part-row]").count() == 2                       # code and write-up to start with
    form.locator("button:text-is('Add a part')").click()
    form.locator("[data-part-row] >> nth=2").get_by_label("Part").fill("Demo video")
    assert "Total: 110 points" in form.locator("[data-total]").inner_text()
    form.locator("[data-part-row] >> nth=2").locator("button:text-is('Remove part')").click()
    form.locator("#project-publish").check()
    form.locator("button:text-is('Create the project')").click()
    page.wait_for_selector("main .tabs a.active:text-is('Project')")
    assert "2 parts · 100 points" in page.inner_text("main")
    assert page.locator("main section[data-part=writeup]").count() == 1

    r = client.post(f"/v2/courses/{ch}/assignments/final/project-submissions", headers=bearer(STUDENT),
                    files={"writeup": ("report.pdf", PDF, "application/pdf")},
                    data={"repo_url": "https://github.com/stu/lanes", "outputs_dir": "results"})
    assert r.status_code == 201, r.text
    llm.grade_reply = REVIEW
    page.click("main .tabs a:text-is('Submissions')")
    page.click("main button:text-is('Draft AI reviews for 1')")
    flashed(page, "AI reviews drafted for 1 submission")
    row = page.locator(f"tr[data-student='{STUDENT}']")
    assert "Drafted" in row.inner_text() and "stu/lanes" in row.inner_text()
    row.locator("a:text-is('Mark')").click()
    page.wait_for_selector("main [data-review]")
    assert "A solid pipeline." in page.inner_text("main [data-review]") and "For staff only" in page.inner_text("main [data-review]")
    assert "stu/lanes at aaaaaaa" in page.inner_text("main [data-project-links]")
    code = page.locator("main section[data-part=code]")
    assert code.get_by_label("Feedback to the student").input_value() == "main.py runs."    # starts as the AI draft
    code.get_by_label("Marks (out of 50)").fill("45")
    page.locator("main section[data-part=writeup]").get_by_label("Marks (out of 50)").fill("40")
    page.click("main button:text-is('Save marks')")
    flashed(page, "Marked: 85 / 100")
    assert page.errors == [], page.errors
    page.go_back()
    page.wait_for_selector(f"tr[data-student='{STUDENT}']")
    confirm(page, "Release grades")
    flashed(page, "1 grades released to students.")
    mine = client.get(f"/v2/courses/{ch}/assignments/final/submissions/me", headers=bearer(STUDENT)).json()
    assert mine["grade"]["total"] == 85 and mine["grade"]["questions"]["code"]["feedback"] == "main.py runs."
    assert page.errors == []


def test_student_submits_a_project_and_asks_the_tutor(page, server, world, client, llm, gh):
    from tests.v2.test_projects import PARTS, PDF
    ch = world["ch"]
    r = client.put(f"/v2/courses/{ch}/assignments/final/project", headers=bearer(PROF),
                   json={"title": "Lane detection", "brief": "Find the **lanes**.", "parts": PARTS, "publish": True})
    assert r.status_code == 200, r.text
    sign_in(page, server, STUDENT)
    page.goto(course_url(server, world))
    assert "Project" in page.locator("tr[data-assignment=final]").inner_text()
    page.click("tr[data-assignment=final] a")
    page.wait_for_selector("main form[data-submit-project]")
    assert "3 parts · 100 points" in page.inner_text("main")
    assert "Runs end to end" in page.inner_text("main section[data-part=code]")
    assert page.locator("main a:text-is('Download the notebook')").count() == 0
    page.set_input_files("#writeup-file", files=[{"name": "report.pdf", "mimeType": "application/pdf", "buffer": PDF}])
    form = page.locator("form[data-submit-project]")
    form.get_by_label("GitHub repository").fill("https://github.com/stu/nope")
    form.get_by_label("Outputs directory").fill("results")
    form.locator("button:text-is('Submit')").click()
    page.wait_for_selector("main .status.error:has-text('can\\'t find stu/nope')")
    page.errors.clear()             # the browser logs that deliberate 422
    form.get_by_label("GitHub repository").fill("https://github.com/stu/lanes")
    form.locator("button:text-is('Submit')").click()
    flashed(page, "Submitted (attempt 1): commit aaaaaaa of stu/lanes and report.pdf")
    assert "report.pdf" in page.inner_text("main [data-project-links]")
    href = page.locator("main [data-project-links] a:text-is('report.pdf')").get_attribute("href")
    assert client.get(href, headers=bearer(STUDENT)).content == PDF
    # Submitting again may keep the write-up.
    page.locator("form[data-submit-project] button:text-is('Submit again')").click()
    flashed(page, "Submitted (attempt 2)")

    page.locator("form[data-ask]").get_by_label("Ask the tutor about your project").fill("How do I start?")
    page.click("form[data-ask] button:text-is('Ask')")
    page.wait_for_selector("main .thread .turn.tutor:has-text('Think about joints.')")
    assert "How do I start?" in page.inner_text("main .thread")
    assert "open-ended project" in llm.stream_calls[-1]["system"]
    # Follow-up messages go from the conversation page.
    page.locator("form[data-composer]").get_by_label("Your message").fill("And then?")
    page.click("form[data-composer] button:text-is('Send')")
    page.wait_for_selector("main .thread .turn.student:has-text('And then?')")
    assert page.errors == []


def test_a_staff_test_is_labelled_and_left_out(page, server, world, client, llm):
    """The instructor tried the lab from the panel: their submission is graded
    but listed apart, not counted, and the release leaves it out."""
    from tests.v2.test_threads import notebook
    ch = world["ch"]
    released_grade(client, ch)
    base = f"/v2/courses/{ch}/assignments/hw1"
    assert client.post(f"{base}/submissions", headers=bearer(PROF),
                       json={"notebook": notebook(dof_answer="6", jac_answer=""), "client": "jupyter"}).status_code == 201
    assert client.post(f"{base}/grade", headers=bearer(PROF), json={}).status_code == 200

    sign_in(page, server, PROF)
    page.goto(course_url(server, world, "/assignments/hw1"))
    row = page.locator(f"tr[data-student='{PROF}']")
    assert "Staff test" in row.inner_text() and "Never released" in row.inner_text()
    summary = page.inner_text("main")
    assert "1 of 1 student submitted" in summary and "1 staff test, not counted" in summary
    assert page.locator("button:text-is('Release grades')").count() == 0     # the student's is already out
    row.locator("a").first.click()
    page.wait_for_selector("main .notice")
    assert "A staff test" in page.inner_text("main .notice")
    assert page.locator("button:text-is('Accept the AI grade')").count() == 0
    assert page.errors == []
