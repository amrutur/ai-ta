"""A mock LTI 1.3 platform (LMS) for tests: keys, JWKS, login and signed launches.

The ``platform`` and ``reg`` fixtures that use it live in tests/v2/conftest.py.
"""

import time
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from v2.lti import launch as lti_launch

ISS = "https://moodle.example.edu"
CLIENT = "client-abc"
DEPLOY = "dep-1"
LAUNCH_URL = "http://testserver/v2/lti/launch"
C = lti_launch.CLAIM
LEARNER = "http://purl.imsglobal.org/vocab/lis/v2/membership#Learner"
INSTRUCTOR = "http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"
TA_SUB = "http://purl.imsglobal.org/vocab/lis/v2/membership/Instructor#TeachingAssistant"
AGS_SCOPES = ["https://purl.imsglobal.org/spec/lti-ags/scope/lineitem",
              "https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly",
              "https://purl.imsglobal.org/spec/lti-ags/scope/score"]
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
                                   "scope": AGS_SCOPES},
        }
        for k, v in extra.items():
            if v is None:
                claims.pop(k, None)
            else:
                claims[k] = v
        return jwt.encode(claims, key or self.key, algorithm="RS256", headers={"kid": kid or self.kid})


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
