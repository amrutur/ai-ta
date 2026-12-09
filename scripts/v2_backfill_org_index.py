"""Backfill the per-user org index (users/{email}/orgs/{org}) from orgs/*/members/*.

/v2/me lists a person's orgs from that index, which set_org_member writes since
the console's step 1 (2026-12-09). Run this once per database to cover org
memberships created before then. It only reports, unless --apply is given.

    python scripts/v2_backfill_org_index.py --project ai-ta-486602 --database ai-ta-staging \
        --token "$(gcloud auth print-access-token)"            # report
    ... --apply                                                  # write
"""

from __future__ import annotations

import argparse
import asyncio


async def backfill(db, apply: bool) -> list[tuple[str, str]]:
    """Return the (org_id, email) pairs missing from the index; write them if ``apply``."""
    missing = []
    async for org in db.collection("orgs").stream():
        async for m in db.collection("orgs").document(org.id).collection("members").stream():
            data = m.to_dict() or {}
            ref = db.collection("users").document(m.id).collection("orgs").document(org.id)
            if (await ref.get()).exists:
                continue
            missing.append((org.id, m.id))
            if apply:
                await ref.set({"org_id": org.id, "role": data.get("role"), "status": data.get("status"),
                               "updated_at": data.get("updated_at")}, merge=True)
    return missing


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--project", required=True)
    ap.add_argument("--database", default="(default)")
    ap.add_argument("--token", default=None, help="OAuth access token (gcloud auth print-access-token)")
    ap.add_argument("--apply", action="store_true", help="write the missing entries")
    args = ap.parse_args()

    from google.cloud import firestore
    creds = None
    if args.token:
        from google.oauth2.credentials import Credentials
        creds = Credentials(args.token)
    db = firestore.AsyncClient(project=args.project, database=args.database, credentials=creds)
    missing = asyncio.run(backfill(db, args.apply))
    for org_id, email in missing:
        print(f"{'added' if args.apply else 'missing'}: {email} in {org_id}")
    print(f"{len(missing)} {'added' if args.apply else 'missing (run with --apply to add)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
