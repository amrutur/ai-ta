"""LTI 1.3 core against a mock platform (IMPLEMENTATION_PLAN phase 5).

The test acts as the LMS: it holds an RSA key, serves its JWKS through a
fake fetcher, answers the OIDC login redirect and signs id_tokens.
"""

import asyncio
import datetime as dt
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

import platform_config
from tests.v2.conftest import ADMIN, bearer
from v2.lti import keys as tool_keys
from v2.lti import launch as lti_launch
from v2.lti.jwks import PlatformJwks, get_platform_jwks

ISS = "https://moodle.example.edu"
CLIENT = "client-abc"
DEPLOY = "dep-1"
LAUNCH_URL = "http://testserver/v2/lti/launch"
C = lti_launch.CLAIM
LEARNER = "http://purl.imsglobal.org/vocab/lis/v2/membership#Learner"
INSTRUCTOR = "http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"
TA_SUB = "http://purl.imsglobal.org/vocab/lis/v2/membership/Instructor#TeachingAssistant"
INST_ADMIN = "http://purl.imsglobal.org/vocab/lis/v2/institution/person#Administrator"

_KEYS = {}


def rsa_key(name="platform", bits=2048):
    if name not in _KEYS:
        _KEYS[name] = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return _KEYS[name]


class MockPlatform:
    def __init__(self):
        self.key, self.kid = rsa_key(), "plat-1"
        self.published = [(self.key, self.kid)]
        self.fetches = 0

    async def fetch(self, url):
        assert url == f"{ISS}/jwks"
        self.fetches += 1
        return {"keys": [{**RSAAlgorithm.to_jwk(k.public_key(), as_dict=True), "kid": kid, "alg": "RS256",
                          "use": "sig"} for k, kid in self.published]}

    def id_token(self, nonce, sub="user-1", roles=(LEARNER,), context_id="course-42", key=None, kid=None,
                 aud=CLIENT, **extra):
        now = int(time.time())
        claims = {
            "iss": ISS, "aud": aud, "sub": sub, "iat": now, "exp": now + 300, "nonce": nonce,
            "name": "Asha Rao", "email": "asha@iisc.ac.in",
            C + "message_type": "LtiResourceLinkRequest", C + "version": "1.3.0",
            C + "deployment_id": DEPLOY, C + "target_link_uri": LAUNCH_URL,
            C + "resource_link": {"id": "rl-1"}, C + "roles": list(roles),
            C + "context": {"id": context_id, "label": "CP260", "title": "Robotics"},
            lti_launch.NRPS_CLAIM: {"context_memberships_url": f"{ISS}/nrps/42", "service_versions": ["2.0"]},
            lti_launch.AGS_CLAIM: {"lineitems": f"{ISS}/ags/42/lineitems",
                                   "scope": ["https://purl.imsglobal.org/spec/lti-ags/scope/score"]},
        }
        for k, v in extra.items():
            if v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": kid or self.kid})


@pytest.fixture
def platform(app, fdb):
    p = MockPlatform()
    jw = PlatformJwks(fetch=p.fetch)
    app.dependency_overrides[get_platform_jwks] = lambda: jw
    fdb.seed("orgs/iisc", {"org_id": "iisc", "name": "IISc", "status": "active"})
    return p


@pytest.fixture
def reg(client, platform):
    r = client.post("/v2/platform/lti/registrations", headers=bearer(ADMIN), json={
        "name": "IISc Moodle", "issuer": ISS, "client_id": CLIENT, "auth_login_url": f"{ISS}/auth",
        "auth_token_url": f"{ISS}/token", "jwks_url": f"{ISS}/jwks", "deployment_ids": [DEPLOY],
        "org_id": "iisc", "email_domains": ["iisc.ac.in"]})
    assert r.status_code == 201, r.text
    return r.json()


def login(client, **params):
    q = {"iss": ISS, "login_hint": "hint-1", "target_link_uri": LAUNCH_URL, "client_id": CLIENT,
         "lti_message_hint": "mh", **params}
    r = client.post("/v2/lti/login", data=q, follow_redirects=False)
    assert r.status_code == 302, r.text
    loc = urlsplit(r.headers["location"])
    return {k: v[0] for k, v in parse_qs(loc.query).items()}, loc


def launch(client, platform, **claims):
    auth, _ = login(client)
    token = platform.id_token(auth["nonce"], **claims)
    return client.post("/v2/lti/launch", data={"id_token": token, "state": auth["state"]}), token, auth


def setup_course(client, platform, **claims):
    """Instructor's first launch, then 'create course'."""
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in", **claims)
    assert r.status_code == 200 and "Create a new AI-TA course" in r.text, r.text
    ticket = r.text.split('name="ticket" value="')[1].split('"')[0]
    return client.post("/v2/lti/setup", data={"ticket": ticket, "action": "create", "course_id": "cp260",
                                               "term_id": "2026", "course_name": "Robotics"})


def connect_key(page: str) -> str:
    return page.split('id="key" readonly size="48" value="')[1].split('"')[0]


# ---------------------------------------------------------------------------
# Registrations
# ---------------------------------------------------------------------------

def test_registration_admin_api(client, platform, reg):
    assert reg["reg_id"] == lti_launch.registration_id(ISS, CLIENT) and reg["status"] == "active"
    body = {"issuer": ISS, "client_id": CLIENT, "auth_login_url": f"{ISS}/a", "auth_token_url": f"{ISS}/t",
            "jwks_url": f"{ISS}/j"}
    assert client.post("/v2/platform/lti/registrations", headers=bearer("prof@x.org"), json=body).status_code == 403
    assert client.post("/v2/platform/lti/registrations", headers=bearer(ADMIN), json=body).status_code == 409
    bad = {**body, "client_id": "other", "jwks_url": "http://evil.example/j"}
    assert client.post("/v2/platform/lti/registrations", headers=bearer(ADMIN), json=bad).status_code == 422
    nog = {**body, "client_id": "other", "org_id": "nope"}
    assert client.post("/v2/platform/lti/registrations", headers=bearer(ADMIN), json=nog).status_code == 404
    url = f"/v2/platform/lti/registrations/{reg['reg_id']}"
    r = client.patch(url, headers=bearer(ADMIN), json={"deployment_ids": [DEPLOY, "dep-2"], "status": "disabled"})
    assert r.json()["deployment_ids"] == [DEPLOY, "dep-2"] and r.json()["status"] == "disabled"
    assert [g["reg_id"] for g in client.get("/v2/platform/lti/registrations",
                                            headers=bearer(ADMIN)).json()["registrations"]] == [reg["reg_id"]]
    assert client.get(url, headers=bearer("prof@x.org")).status_code == 403


def test_tool_config_and_jwks(client, monkeypatch):
    cfg = client.get("/v2/lti/config").json()
    assert cfg["initiate_login_uri"] == "http://testserver/v2/lti/login"
    assert cfg["redirect_uris"] == [LAUNCH_URL]
    monkeypatch.setenv("AITA_PUBLIC_URL", "https://aita.example.org")
    assert client.get("/v2/lti/config").json()["jwks_uri"] == "https://aita.example.org/v2/lti/jwks"

    pems = b"".join(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()) for k in (rsa_key("tool-new"), rsa_key("tool-old")))
    keys = tool_keys.parse_keys(pems.decode())
    tool_keys.set_tool_keys(keys)
    try:
        published = client.get("/v2/lti/jwks").json()["keys"]
        assert [k["kid"] for k in published] == [k.kid for k in keys] and len({k.kid for k in keys}) == 2
        assert tool_keys.signing_key().kid == keys[0].kid and "d" not in published[0]
        # A published key verifies what the tool signs.
        token = jwt.encode({"x": 1}, keys[0].private_key, algorithm="RS256", headers={"kid": keys[0].kid})
        pub = jwt.PyJWK(published[0])
        assert jwt.decode(token, pub, algorithms=["RS256"]) == {"x": 1}
    finally:
        tool_keys.set_tool_keys([])
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    with pytest.raises(ValueError, match="2048"):
        tool_keys.parse_keys(small.decode())


# ---------------------------------------------------------------------------
# Login initiation
# ---------------------------------------------------------------------------

def test_login_redirects_to_the_platform(client, reg, fdb):
    q, loc = login(client)
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == f"{ISS}/auth"
    assert q["redirect_uri"] == LAUNCH_URL and q["client_id"] == CLIENT and q["login_hint"] == "hint-1"
    assert q["response_mode"] == "form_post" and q["prompt"] == "none" and q["lti_message_hint"] == "mh"
    st = fdb.docs[("lti_states", q["state"])]
    assert st["nonce"] == q["nonce"] and st["reg_id"] == reg["reg_id"]
    # GET works too, and client_id is optional when the issuer has one registration.
    r = client.get("/v2/lti/login", params={"iss": ISS, "login_hint": "h", "target_link_uri": LAUNCH_URL},
                   follow_redirects=False)
    assert r.status_code == 302


def test_login_refusals(client, reg):
    base = {"iss": ISS, "login_hint": "h", "target_link_uri": LAUNCH_URL}
    cases = [({"iss": "https://unknown.lms"}, 400, "not registered"),
             ({"client_id": "someone-else"}, 400, "not registered"),
             ({"lti_deployment_id": "dep-x"}, 403, "not registered for this LMS"),
             ({"target_link_uri": "https://evil.example/x"}, 400, "not an AI-TA URL"),
             ({"login_hint": ""}, 400, "missing")]
    for over, status, text in cases:
        r = client.post("/v2/lti/login", data={**base, **over}, follow_redirects=False)
        assert r.status_code == status and text in r.text, over


# ---------------------------------------------------------------------------
# Launch: the happy path
# ---------------------------------------------------------------------------

def test_instructor_creates_course_then_students_join(client, platform, reg, fdb):
    r = setup_course(client, platform)
    assert r.status_code == 200 and "Robotics" in r.text and "(instructor)" in r.text, r.text
    ch = "iisc2026cp260"
    course = fdb.docs[("courses", ch)]
    assert course["lti_managed"] and course["enrollment_mode"] == "lti" and course["org_id"] == "iisc"
    m = fdb.docs[("courses", ch, "members", "prof@iisc.ac.in")]
    assert m["role"] == "instructor" and m["source"] == "lti"
    ctx = next(v for k, v in fdb.docs.items() if k[0] == "lti_contexts")
    assert ctx["course_handle"] == ch and ctx["context_id"] == "course-42"
    assert ctx["nrps_url"] == f"{ISS}/nrps/42" and ctx["ags_lineitems_url"] == f"{ISS}/ags/42/lineitems"

    # A student launches from the same LMS course.
    r, _, _ = launch(client, platform, sub="stu-7", email="ravi@iisc.ac.in", name="Ravi")
    assert r.status_code == 200 and "(student)" in r.text, r.text
    m = fdb.docs[("courses", ch, "members", "ravi@iisc.ac.in")]
    assert m["role"] == "student" and m["status"] == "active" and m["source"] == "lti" and m["lti_sub"] == "stu-7"
    # The browser is now signed in as the student ...
    assert client.get("/v2/me").json()["email"] == "ravi@iisc.ac.in"
    # ... and the connect key gives the notebook client a token, once.
    key = connect_key(r.text)
    tok = client.post("/v2/auth/token", json={"device_code": key})
    assert tok.status_code == 200 and tok.json()["email"] == "ravi@iisc.ac.in"
    assert client.post("/v2/auth/token", json={"device_code": key}).json()["error"] == "invalid_grant"
    me = client.get("/v2/me", headers={"Authorization": f"Bearer {tok.json()['access_token']}"}).json()
    assert me["email"] == "ravi@iisc.ac.in"


def test_link_existing_course(client, platform, reg, fdb):
    from v2.store import Store
    fdb.seed("courses/iisc-2026-old", {"course_handle": "iisc-2026-old", "org_id": "iisc", "course_name": "Old"})
    fdb.seed("courses/other-2026-x", {"course_handle": "other-2026-x", "org_id": "other", "course_name": "X"})
    from tests.v2.fake_firestore import FieldFilter, Increment
    st = Store(fdb, field_filter=FieldFilter, increment=Increment)
    for ch in ("iisc-2026-old", "other-2026-x"):
        asyncio.run(st.set_member(ch, "prof@iisc.ac.in", "instructor", "active", "manual"))
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], sub="prof-1", email="prof@iisc.ac.in")
    assert "iisc-2026-old" in r.text and "other-2026-x" not in r.text   # other org's course not offered
    ticket = r.text.split('name="ticket" value="')[1].split('"')[0]
    bad = client.post("/v2/lti/setup", data={"ticket": ticket, "action": "link", "course_handle": "other-2026-x"})
    assert bad.status_code == 403
    ok = client.post("/v2/lti/setup", data={"ticket": ticket, "action": "link", "course_handle": "iisc-2026-old"})
    assert ok.status_code == 200 and "Old" in ok.text
    assert fdb.docs[("courses", "iisc-2026-old")]["lti_managed"] is True
    # The manual instructor membership is kept, not replaced by an lti one.
    assert fdb.docs[("courses", "iisc-2026-old", "members", "prof@iisc.ac.in")]["source"] == "manual"
    forged = ticket[:-3] + ("AAA" if not ticket.endswith("AAA") else "BBB")
    assert client.post("/v2/lti/setup", data={"ticket": forged, "action": "link",
                                              "course_handle": "iisc-2026-old"}).status_code == 400


def test_student_in_unmapped_context(client, platform, reg):
    r, _, _ = launch(client, platform)
    assert r.status_code == 409 and "not set up in AI-TA yet" in r.text


def test_deep_linking_is_not_yet_supported(client, platform, reg):
    r, _, _ = launch(client, platform, roles=[INSTRUCTOR], **{C + "message_type": "LtiDeepLinkingRequest"})
    assert r.status_code == 400 and "deep linking" in r.text


# ---------------------------------------------------------------------------
# Launch: validation failures
# ---------------------------------------------------------------------------

def refused(r, status, text):
    assert r.status_code == status and text in r.text, (r.status_code, r.text)


def test_bad_signature(client, platform, reg):
    impostor = rsa_key("impostor")
    refused(launch(client, platform, key=impostor)[0], 401, "signature is not valid")


def test_wrong_audience_and_azp(client, platform, reg):
    refused(launch(client, platform, aud="another-tool")[0], 401, "not issued for this tool")
    refused(launch(client, platform, aud=[CLIENT, "another-tool"])[0], 401, "authorized party")
    refused(launch(client, platform, aud=[CLIENT, "x"], azp="x")[0], 401, "authorized party")
    r, _, _ = launch(client, platform, aud=[CLIENT, "x"], azp=CLIENT)
    assert r.status_code == 409            # valid; context just is not set up


def test_replays(client, platform, reg, fdb):
    r, token, auth = launch(client, platform)
    assert r.status_code == 409
    # Same POST again: the state was consumed.
    again = client.post("/v2/lti/launch", data={"id_token": token, "state": auth["state"]})
    refused(again, 400, "already used")
    # The id_token under a fresh state: its nonce does not match ...
    q, _ = login(client)
    refused(client.post("/v2/lti/launch", data={"id_token": token, "state": q["state"]}), 401, "nonce does not match")
    # ... and a state forged to carry the old nonce hits the single-use nonce record.
    fdb.seed("lti_states/forged", {"nonce": auth["nonce"], "issuer": ISS, "reg_id": reg["reg_id"],
                                   "expires_at": dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)})
    refused(client.post("/v2/lti/launch", data={"id_token": token, "state": "forged"}), 401, "already used")


def test_unknown_deployment(client, platform, reg):
    refused(launch(client, platform, **{C + "deployment_id": "dep-9"})[0], 403, "not registered for this LMS")


def test_expired_and_future_tokens(client, platform, reg):
    now = int(time.time())
    refused(launch(client, platform, iat=now - 1200, exp=now - 600)[0], 401, "expired")
    refused(launch(client, platform, iat=now + 900, exp=now + 1200)[0], 401, "future")
    r, _, _ = launch(client, platform, iat=now - 400, exp=now - 60)     # within the 300 s skew
    assert r.status_code == 409


def test_expired_state_and_missing_claims(client, platform, reg, fdb):
    auth, _ = login(client)
    fdb.docs[("lti_states", auth["state"])]["expires_at"] = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    r = client.post("/v2/lti/launch", data={"id_token": platform.id_token(auth["nonce"]), "state": auth["state"]})
    refused(r, 400, "took too long")
    refused(launch(client, platform, **{C + "version": "1.1"})[0], 400, "1.3.0")
    refused(launch(client, platform, sub=None)[0], 401, "not valid")
    refused(launch(client, platform, **{C + "context": None})[0], 400, "no course context")
    refused(client.post("/v2/lti/launch", data={"state": "x"}), 400, "missing")


def test_disabled_registration(client, platform, reg):
    auth, _ = login(client)
    client.patch(f"/v2/platform/lti/registrations/{reg['reg_id']}", headers=bearer(ADMIN), json={"status": "disabled"})
    r = client.post("/v2/lti/launch", data={"id_token": platform.id_token(auth["nonce"]), "state": auth["state"]})
    refused(r, 403, "not active")
    r = client.post("/v2/lti/login", data={"iss": ISS, "login_hint": "h", "target_link_uri": LAUNCH_URL})
    refused(r, 400, "not registered")


def test_key_rotation_refetches_jwks_once(client, platform, reg):
    assert launch(client, platform)[0].status_code == 409
    assert platform.fetches == 1
    assert launch(client, platform)[0].status_code == 409
    assert platform.fetches == 1                                       # cached
    new = rsa_key("platform-2")
    platform.published.append((new, "plat-2"))
    assert launch(client, platform, key=new, kid="plat-2")[0].status_code == 409
    assert platform.fetches == 2                                       # unknown kid → refetch
    refused(launch(client, platform, key=new, kid="plat-3")[0], 401, "not in its JWKS")
    assert platform.fetches == 2                                       # but not again within the window


def test_state_cookie_when_required(client, platform, reg):
    platform_config.use(platform_config.with_overrides({"lti": {"require_state_cookie": True}}))
    assert launch(client, platform)[0].status_code == 409            # same browser: cookie present
    auth, _ = login(client)
    client.cookies.clear()
    r = client.post("/v2/lti/launch", data={"id_token": platform.id_token(auth["nonce"]), "state": auth["state"]})
    refused(r, 400, "did not start in this browser")


# ---------------------------------------------------------------------------
# Roles and identities
# ---------------------------------------------------------------------------

def test_role_mapping():
    role = lti_launch.course_role
    assert role([LEARNER]) == "student"
    assert role([INSTRUCTOR]) == "instructor"
    assert role([INSTRUCTOR, TA_SUB]) == "ta"
    assert role(["http://purl.imsglobal.org/vocab/lis/v2/membership#TeachingAssistant"]) == "ta"
    assert role([LEARNER, INSTRUCTOR]) == "instructor"
    assert role(["Learner"]) == "student" and role(["Instructor"]) == "instructor"
    assert role([INST_ADMIN]) is None
    assert role(["http://purl.imsglobal.org/vocab/lis/v2/membership#Mentor"]) is None
    assert role([]) is None


def test_roles_reach_memberships(client, platform, reg, fdb):
    setup_course(client, platform)
    ch = "iisc2026cp260"
    launch(client, platform, sub="ta-1", email="ta@iisc.ac.in", roles=[INSTRUCTOR, TA_SUB])
    assert fdb.docs[("courses", ch, "members", "ta@iisc.ac.in")]["role"] == "ta"
    r, _, _ = launch(client, platform, sub="dean", email="dean@iisc.ac.in", roles=[INST_ADMIN])
    refused(r, 403, "does not include AI-TA access")
    assert ("courses", ch, "members", "dean@iisc.ac.in") not in fdb.docs
    # The LMS changes a student's role: the membership follows.
    launch(client, platform, sub="stu-1", email="s1@iisc.ac.in")
    launch(client, platform, sub="stu-1", email="s1@iisc.ac.in", roles=[INSTRUCTOR, TA_SUB])
    assert fdb.docs[("courses", ch, "members", "s1@iisc.ac.in")]["role"] == "ta"
    # An instructor's removal in AI-TA is not undone by a launch.
    fdb.docs[("courses", ch, "members", "s1@iisc.ac.in")].update(status="removed", source="manual")
    refused(launch(client, platform, sub="stu-1", email="s1@iisc.ac.in")[0], 403, "removed")


def test_identity_mapping(client, platform, reg, fdb):
    setup_course(client, platform)
    # Untrusted domain → stable synthetic id.
    r, _, _ = launch(client, platform, sub="ext-1", email="someone@gmail.com")
    assert "your LMS account" in r.text
    u = fdb.docs[("lti_users", lti_launch.user_key(ISS, "ext-1"))]
    assert u["synthetic"] and u["email"].endswith("@lti.local") and u["lms_email"] == "someone@gmail.com"
    # Same LMS user later: same identity, even if the LMS email changes.
    launch(client, platform, sub="ext-1", email="changed@iisc.ac.in")
    assert fdb.docs[("lti_users", lti_launch.user_key(ISS, "ext-1"))]["email"] == u["email"]
    # Email withheld → synthetic.
    launch(client, platform, sub="anon", email=None)
    assert fdb.docs[("lti_users", lti_launch.user_key(ISS, "anon"))]["synthetic"]
    # An LMS can never sign someone in as a platform admin.
    launch(client, platform, sub="evil", email=ADMIN.replace("test.com", "iisc.ac.in"))
    fdb.seed("users/boss@iisc.ac.in", {"email": "boss@iisc.ac.in", "platform_roles": ["platform_admin"]})
    launch(client, platform, sub="evil-2", email="boss@iisc.ac.in")
    assert fdb.docs[("lti_users", lti_launch.user_key(ISS, "evil-2"))]["synthetic"]
    # Trusting every domain.
    assert lti_launch.email_trusted("a@b.org", ["*"]) and not lti_launch.email_trusted("a@b.org", ["c.org"])
    assert not lti_launch.email_trusted("", ["*"])


def test_existing_manual_role_is_not_lowered(client, platform, reg, fdb):
    setup_course(client, platform)
    ch = "iisc2026cp260"
    from tests.v2.fake_firestore import FieldFilter, Increment
    from v2.store import Store
    asyncio.run(Store(fdb, field_filter=FieldFilter, increment=Increment).set_member(
        ch, "co@iisc.ac.in", "instructor", "active", "manual"))
    r, _, _ = launch(client, platform, sub="co", email="co@iisc.ac.in")   # Learner in the LMS (student view)
    assert "(instructor)" in r.text
    assert fdb.docs[("courses", ch, "members", "co@iisc.ac.in")]["source"] == "manual"


def test_ids_are_stable():
    a = lti_launch.context_key(ISS, DEPLOY, "c1")
    assert a == lti_launch.context_key(ISS, DEPLOY, "c1") != lti_launch.context_key(ISS, "dep-2", "c1")
    assert lti_launch.user_key(ISS, "u") != lti_launch.user_key(ISS + "x", "u")
    assert len(lti_launch.registration_id(ISS, CLIENT)) == 20


def test_unreachable_platform_jwks(client, platform, reg):
    async def down(url):
        raise OSError("connection refused")
    platform.fetch = down
    jw = PlatformJwks(fetch=down)
    client.app.dependency_overrides[get_platform_jwks] = lambda: jw
    refused(launch(client, platform)[0], 401, "Could not load the platform keys")
