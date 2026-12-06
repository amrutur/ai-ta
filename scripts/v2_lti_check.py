"""Check a course's LMS link end to end (manual; not run in CI).

    python scripts/v2_lti_check.py --base http://host.docker.internal:8080 --token "$TOKEN" --course CH
        [--roster-sync] [--assignment AID [--resend]]

TOKEN is an instructor's AI-TA access token (device flow, or the connect key
from an LMS launch redeemed at /v2/auth/token). The script prints:

1. the tool configuration to enter in the LMS (/v2/lti/config);
2. the linked LMS courses, with a live call to each service: a service token,
   the first roster page (NRPS) and the grade columns (AGS);
3. with --roster-sync, the roster sync result;
4. with --assignment and --resend, the resend of released grades.

Exit status 1 if any linked course or check reported a problem.
See docs/v2/MOODLE_DEV.md for a local Moodle to run it against.
"""

import argparse
import json
import sys

import httpx


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="AI-TA origin, e.g. http://host.docker.internal:8080")
    ap.add_argument("--token", required=True)
    ap.add_argument("--course", required=True)
    ap.add_argument("--roster-sync", action="store_true")
    ap.add_argument("--assignment")
    ap.add_argument("--resend", action="store_true")
    a = ap.parse_args()
    h = {"Authorization": f"Bearer {a.token}"}
    ok = True
    with httpx.Client(base_url=a.base.rstrip("/") + "/v2", headers=h, timeout=60) as c:
        print("tool config:", json.dumps(c.get("/lti/config").json(), indent=2))
        r = c.get(f"/courses/{a.course}/lti", params={"check": True})
        r.raise_for_status()
        status = r.json()
        print(f"\ncourse {a.course}: lti_managed={status['lti_managed']}")
        if not status["contexts"]:
            print("  no linked LMS course: launch the tool from the LMS course as its instructor first")
            ok = False
        for ctx in status["contexts"]:
            print(f"  {ctx['lms']} / {ctx['context_title']} ({ctx['context_label']})")
            print(f"    roster service: {ctx['roster_service']}, grade service: {ctx['grade_service']}")
            print(f"    grade scopes: {', '.join(s.rsplit('/', 1)[1] for s in ctx['grade_scopes']) or 'none'}")
            for k, v in (ctx.get("check") or {}).items():
                print(f"    check {k}: {v}")
                ok &= str(v).startswith("ok")
            ok &= ctx["registration_active"]
        if a.roster_sync:
            r = c.post(f"/courses/{a.course}/lti/roster-sync")
            print("\nroster sync:", r.status_code, json.dumps(r.json(), indent=2))
            ok &= r.status_code == 200 and not r.json().get("errors")
        if a.assignment and a.resend:
            r = c.post(f"/courses/{a.course}/assignments/{a.assignment}/grades/lms-sync")
            print("\ngrade resend:", r.status_code, json.dumps(r.json(), indent=2))
            ok &= r.status_code == 200 and not r.json().get("failed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
