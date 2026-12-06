"""Write the env file for the v2 staging service from production's environment.

    gcloud run services describe ai-ta --region asia-south1 --format=json \
      | python scripts/v2_staging_env.py --url "$STAGING_URL" --database ai-ta-staging \
          --bucket "$STAGING_BUCKET" > env-staging.yaml

Copies every plain env var of the production service, then overrides the ones
that must differ on staging (database, buckets, public URL, OAuth redirect, v2
switch, LTI key). Secret references (``valueFrom``) cannot go into an env file;
they are listed on stderr so you can pass them with ``--update-secrets``.
The output holds no secret values, but keep it out of git (``.gitignore`` has it).
"""

import argparse
import json
import sys


def staging_env(service: dict, url: str, database: str, bucket: str, lti_secret: str) -> tuple[dict, list]:
    env, refs = {}, []
    for e in service["spec"]["template"]["spec"]["containers"][0].get("env", []):
        if "value" in e:
            env[e["name"]] = e["value"]
        elif "valueFrom" in e:
            refs.append(e)
    url = url.rstrip("/")
    env.update({
        "FIRESTORE_DATABASE_ID": database,
        "BUCKET_NAME": bucket,
        "AITA_BLOB_BUCKET": bucket,
        "AITA_PUBLIC_URL": url,
        "OAUTH_REDIRECT_URI": f"{url}/callback",
        "ENABLE_V2": "1",
    })
    if lti_secret:
        env["LTI_TOOL_KEY_SECRET"] = lti_secret
    return env, refs


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="staging service URL, https://...run.app")
    ap.add_argument("--database", required=True, help="staging Firestore database id")
    ap.add_argument("--bucket", required=True, help="staging Cloud Storage bucket")
    ap.add_argument("--lti-secret", default="", help="Secret Manager version of the LTI tool key")
    a = ap.parse_args()
    env, refs = staging_env(json.load(sys.stdin), a.url, a.database, a.bucket, a.lti_secret)
    for k in sorted(env):
        print(f"{k}: {json.dumps(env[k])}")  # a JSON string is a valid YAML scalar
    for e in refs:
        ref = e["valueFrom"].get("secretKeyRef", {})
        print(f"secret reference not copied: {e['name']} -> {ref.get('name')}:{ref.get('key')} "
              f"(add --update-secrets {e['name']}={ref.get('name')}:{ref.get('key')})", file=sys.stderr)
    print(f"{len(env)} variables written", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
