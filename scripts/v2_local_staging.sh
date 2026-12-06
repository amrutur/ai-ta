#!/bin/bash
# Run AI-TA locally against the STAGING database and bucket, for the Moodle-in-Docker
# walk-through (docs/v2/MOODLE_DEV.md). Never points at production data.
#
#   scripts/v2_local_staging.sh            # from the repo root
#
# Needs env-staging.yaml (docs/DEPLOYMENT.md, "Staging service", step 4) and fresh
# local credentials (gcloud auth application-default login). It takes the staging
# environment and changes what differs on a laptop: plain http, the public URL that
# both the browser and the Moodle container reach, and the localhost OAuth callback.
set -euo pipefail
cd "$(dirname "$0")/.."
test -f env-staging.yaml || { echo "env-staging.yaml not found (see docs/DEPLOYMENT.md)" >&2; exit 1; }
eval "$(python - <<'PY'
import shlex
import yaml
env = yaml.safe_load(open("env-staging.yaml"))
env.update(PRODUCTION="0", AITA_PUBLIC_URL="http://host.docker.internal:8080", PORT="8080", ENABLE_V2="1",
           # Set explicitly: config.py loads .env for unset variables, and .env may name production's callback.
           OAUTH_REDIRECT_URI="http://localhost:8080/callback")
for k, v in env.items():
    print(f"export {k}={shlex.quote(str(v))}")
PY
)"
grep -q "^FIRESTORE_DATABASE_ID: \"ai-ta-staging\"" env-staging.yaml || echo "warning: env-staging.yaml does not name the ai-ta-staging database" >&2
exec python src/api_server.py
