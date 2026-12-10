# Deployment Guide: Google Cloud Run

This guide walks you through deploying the AI Teaching Assistant API to Google Cloud Run.

## Prerequisites

1. **Google Cloud SDK (gcloud CLI)** installed
   ```bash
   # Check if installed
   gcloud --version

   # If not installed, visit: https://cloud.google.com/sdk/docs/install
   ```

2. **Docker** installed
   ```bash
   docker --version
   ```

3. **Authenticated with Google Cloud**
   ```bash
   gcloud auth login
   gcloud config set project ai-ta
   ```

4. **Enable required APIs**
   ```bash
   gcloud services enable \
     cloudbuild.googleapis.com \
     run.googleapis.com \
     artifactregistry.googleapis.com \
     secretmanager.googleapis.com
   ```

## Step 1: Set Up Environment Variables

Create a file to store your production environment variable values (DO NOT commit this file):

```bash
# .env (DO NOT COMMIT)
ADMIN_EMAIL=admin@example.com
GOOGLE_CLOUD_PROJECT=your_project_name
SERVICE_ACCOUNT_EMAIL=email_id@project_id.iam.gserviceaccount.com
FIRESTORE_CLIENT_ID=<id>
FIRESTORE_DATABASE_ID=<database_name>
PRODUCTION=1
```

Firestore database is used in the backend and so a email service account
is needed to access this.

Use the following to create a .yaml file for use with gcloud deployment cli
```bash
sed 's/=/: "/' .env | sed 's/$/"/' > env.yaml
```

## Step 2: Ensure Secrets are in Secret Manager

Make sure all required secrets are stored in Google Cloud Secret Manager.
The env var names below (left) point to the secret names you choose in Secret Manager (right):

| Env Var | Description |
|---------|-------------|
| `OAUTH_CLIENT_ID_KEY_NAME` | OAuth 2.0 client ID |
| `OAUTH_CLIENT_SECRET_KEY_NAME` | OAuth 2.0 client secret |
| `SIGNING_SECRET_KEY_NAME` | HMAC key for signing sessions and JWT tokens |
| `FIRESTORE_PRIVATE_KEY_ID_KEY_NAME` | Firestore service account key ID |
| `FIRESTORE_PRIVATE_KEY_KEY_NAME` | Firestore service account private key |
| `GEMINI_API_KEY_NAME` | Gemini API key |

Create a secret:
```bash
echo -n "your-secret-value" | gcloud secrets create SECRET_NAME --project=$PROJECT_ID --data-file=-
```

**Generating the signing secret key** (used for session cookies and JWT tokens — any random 256-bit string):
```bash
echo -n "$(python3 -c 'import secrets; print(secrets.token_hex(32))')" | \
  gcloud secrets create YOUR_SIGNING_SECRET_NAME --project=$PROJECT_ID --data-file=-
```

## Step 3: Build and Push Docker Image

### Option A: Using Google Cloud Build (Recommended)

This builds the image in the cloud without needing local Docker.

```bash
# Set your project ID
export PROJECT_ID=<your-project-id>
export SERVICE_NAME=<your-service-name>


# Or use Artifact Registry (newer, recommended)
gcloud builds submit --tag asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME
```

### Option B: Build Locally and Push

```bash
# Set your project ID
export PROJECT_ID=<your-project-id>
export SERVICE_NAME=<your-service-name>

# Build the Docker image
docker build -t asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME .

# Configure Docker to use gcloud credentials
gcloud auth configure-docker

# Push the image
docker push asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME
```

## Step 4: Deploy to Cloud Run

```bash
# Set variables
export PROJECT_ID=<your-project-id>
export SERVICE_NAME=<your-service-name>
export REGION=asia-south1

# Deploy to Cloud Run
gcloud run deploy $SERVICE_NAME \
  --image asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME\
  --platform managed \
  --region $REGION \
  --allow-unauthenticated \
  --set-env-vars "GOOGLE_CLOUD_PROJECT=$PROJECT_ID,PRODUCTION=1,FIRESTORE_DATABASE_ID=your-database-id,ADMIN_EMAIL=admin@example.com,FROM_EMAIL=your-gmail@gmail.com,OAUTH_CLIENT_ID_KEY_NAME=oauth-client-id,OAUTH_CLIENT_SECRET_KEY_NAME=oauth-client-secret,SIGNING_SECRET_KEY_NAME=signing-secret,FIRESTORE_PRIVATE_KEY_ID_KEY_NAME=firestore-key-id,FIRESTORE_PRIVATE_KEY_KEY_NAME=firestore-key,SERVICE_ACCOUNT_EMAIL=sa@your-project.iam.gserviceaccount.com,FIRESTORE_CLIENT_ID=123456789,GOOGLE_GENAI_USE_VERTEXAI=True" \
  --memory 2Gi \
  --cpu 2 \
  --timeout 300 \
  --max-instances 10 \
  --min-instances 0
```

> **Warning:** `--set-env-vars` (and `--env-vars-file`) *replace the entire environment* of the new revision. Pass every variable in a single `--set-env-vars` (repeating the flag does not accumulate). For later redeploys that only change the image, omit env flags entirely or use `--update-env-vars KEY=VALUE` to change individual variables. A revision missing `ADMIN_EMAIL` and the other variables exits at startup, and Cloud Run reports it as "failed to start and listen on the port defined by PORT=8080".

or if you have the env.yaml file then use 
```bash
gcloud run deploy $SERVICE_NAME \
  --image asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME\
  --platform managed \
  --region $REGION \
  --allow-unauthenticated \
  --env-vars-file env.yaml \
  --memory 2Gi \
  --cpu 2 \
  --timeout 300 \
  --max-instances 10 \
  --min-instances 0
```

## Step 5: Update OAuth Redirect URI

After deployment, Cloud Run will give you a URL like:
```
https://<your-service-name>-622756405105.asia-south1.run.app
```
(Or check with: `gcloud run services describe <your-service-name> --region asia-south1 --format 'value(status.url)'`)

1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Navigate to **APIs & Services** > **Credentials**
3. Edit your OAuth 2.0 Client ID
4. Add to **Authorized redirect URIs**:
   ```
   https://your-cloud-run-url.a.run.app/callback
   ```
5. Click **Save**

## Step 6: Configure Gmail SMTP for Email Notifications (Optional but Recommended)

To enable email notifications for graded assignments, you need a Gmail account with an app password.

Quick steps:
1. Create a Gmail app password (see [GMAIL_SETUP.md](GMAIL_SETUP.md))
2. Store it in Secret Manager as `EMAIL_KEY`:
   ```bash
   echo -n "your-app-password" | gcloud secrets create EMAIL_KEY --project=$PROJECT_ID --data-file=-
   ```
3. Set the `FROM_EMAIL` environment variable to the Gmail address (already done in Step 4)

If you skip this step, the application will work but email notifications won't be sent.

See [GMAIL_SETUP.md](GMAIL_SETUP.md) for complete setup instructions.

## Step 7: Test Your Deployment

```bash
# Get the service URL
gcloud run services describe $SERVICE_NAME --region $REGION --format 'value(status.url)'

# Test the login endpoint
curl https://your-cloud-run-url.a.run.app/login
```

## Updating the Deployment

When you make code changes:

```bash
# 1. Commit your changes to git
git add .
git commit -m "Your changes"
git push

# 2. Rebuild and redeploy
gcloud builds submit --tag asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME

gcloud run deploy $SERVICE_NAME \
  --image asia-south1-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE_NAME \
  --region $REGION \
  --platform managed
```

With v2 enabled, also run the data migrations listed in *Staging service → Data migrations after a redeploy* against the production database (`--database ai-ta`).

## Environment Variables Reference

| Variable | Description | Example |
|----------|-------------|---------|
| `GOOGLE_CLOUD_PROJECT` | Google Cloud project ID | `ai-ta` |
| `PRODUCTION` | Set to 1 for production | `1` |
| `FIRESTORE_DATABASE_ID` | Firestore database ID | `(default)` |
| `ADMIN_EMAIL` | Platform administrator email | `admin@example.com` |
| `FROM_EMAIL` | Gmail address used to send email notifications | `your-gmail@gmail.com` |
| `OAUTH_REDIRECT_URI` | Optional custom redirect URI | Only for dev with ngrok |
| Secret key environment variables (point to Secret Manager secrets) ||
| `OAUTH_CLIENT_ID_KEY_NAME` | Name of secret containing OAuth client ID | `oauth-client-id` |
| `OAUTH_CLIENT_SECRET_KEY_NAME` | Name of secret containing OAuth client secret | `oauth-client-secret` |
| `SIGNING_SECRET_KEY_NAME` | Name of secret for session signing | `signing-secret` |
| `FIRESTORE_PRIVATE_KEY_ID_KEY_NAME` | Name of secret for Firestore key ID | `firestore-key-id` |
| `FIRESTORE_PRIVATE_KEY_KEY_NAME` | Name of secret for Firestore private key | `firestore-key` |
| `GEMINI_API_KEY_NAME` | Name of secret for Gemini API key | `gemini-api-key` |
| v2 ||
| `ENABLE_V2` | Mount the v2 API at `/v2` | `1` |
| `AITA_BLOB_BUCKET` | Media bucket (default `BUCKET_NAME`) | `ai-ta` |
| `AITA_PUBLIC_URL` | Public origin, used in LTI redirect URIs | `https://ai-ta-xxxx.a.run.app` |
| `LTI_TOOL_KEY_SECRET` | Secret Manager version with the LTI tool private key(s) | `projects/ai-ta-486602/secrets/lti-tool-key/versions/latest` |
| `LTI_TOOL_PRIVATE_KEYS` | The same PEM text directly (local runs) | |
| `AITA_GITHUB_TOKEN` | Read-only GitHub token for project submissions in private repositories; inject it from Secret Manager with `--update-secrets` (see "GitHub access for projects") | `aita-github-token:latest` |

## Troubleshooting

### View logs
```bash
gcloud run services logs read $SERVICE_NAME --region $REGION --limit 50
```

### Check service status
```bash
gcloud run services describe $SERVICE_NAME --region $REGION
```

### Test locally with Docker
```bash
docker run -p 8080:8080 \
  -e GOOGLE_CLOUD_PROJECT=ai-ta \
  -e PRODUCTION=0 \
  gcr.io/$PROJECT_ID/$SERVICE_NAME
```

## Security Checklist

- [ ] All secrets stored in Secret Manager (not in environment variables)
- [ ] v2 projects: `AITA_GITHUB_TOKEN` comes from Secret Manager (`--update-secrets`), read-only, scoped to the course organisation, expiring after the term
- [ ] OAuth redirect URIs properly configured
- [ ] Instructor emails configured correctly
- [ ] Service account permissions reviewed
- [ ] Cloud Run service configured with appropriate memory/CPU limits
- [ ] Firestore security rules configured
- [ ] Per-student rate limiting configured for each course (via `/update_course_config`)

## Cost Optimization

- Adjust `--min-instances` to 0 to scale to zero when not in use
- Set appropriate `--max-instances` based on expected load
- Monitor usage in Google Cloud Console > Cloud Run > Metrics


## Platform parameters

The operator's tunable parameters (model chains, tutor history and prompt limits, timeouts, cache TTLs, quotas, media limits) are in `config/platform-config.yaml`, which ships in the image. To change them without editing the repo, put only the keys you want to change in a YAML file, mount it into the service (for example as a Secret Manager secret mounted as a file), and point `AITA_PLATFORM_CONFIG` at it. Add the variable with `--update-env-vars`, so the other variables are kept. The server validates the merged config at startup and refuses to start on an unknown key or an out-of-range value; check the revision logs if a deploy does not become ready. Model chains, the default quota and media limits can also be changed at runtime (Firestore `platform/config`), without a redeploy.

## Media uploads (v2 blob store)

v2 stores student and instructor media in Cloud Storage under `{org}/{course}/blobs/{sha256}` (ARCHITECTURE §15.3). Clients upload directly to the bucket with signed URLs, so files never pass through Cloud Run. One-time setup, using the project's values (`ai-ta-486602`, bucket `ai-ta`, runtime account `326056429620-compute@developer.gserviceaccount.com`):

1. **Bucket.** It defaults to `BUCKET_NAME`. Set `AITA_BLOB_BUCKET` (with `--update-env-vars`) to use a separate bucket.
2. **Signing.** Cloud Run credentials carry no private key, so URLs are signed with the IAM signBlob API. The runtime account needs the Token Creator role on itself:

   ```bash
   gcloud iam service-accounts add-iam-policy-binding 326056429620-compute@developer.gserviceaccount.com \
     --member=serviceAccount:326056429620-compute@developer.gserviceaccount.com \
     --role=roles/iam.serviceAccountTokenCreator --project=ai-ta-486602
   ```

   It also needs `roles/storage.objectAdmin` on the bucket; the default compute account usually has project-wide Editor, which covers this.
3. **Browser uploads (CORS).** The JupyterLab panel uploads from the browser. Allow `PUT` and `GET` with a `Content-Type` header:

   ```bash
   cat > cors.json <<'JSON'
   [{"origin": ["*"], "method": ["PUT", "GET"], "responseHeader": ["Content-Type"], "maxAgeSeconds": 3600}]
   JSON
   gcloud storage buckets update gs://ai-ta --cors-file=cors.json
   ```

   Signed URLs carry the authorisation, so a wildcard origin does not open the bucket. Narrow it to your JupyterHub origins if you prefer.
4. **Lifecycle.** Uploads that were never verified (the client did not call `/complete`) stay under `_pending/`. Delete them after a day:

   ```bash
   cat > lifecycle.json <<'JSON'
   {"rule": [{"action": {"type": "Delete"}, "condition": {"age": 1, "matchesPrefix": ["_pending/"]}}]}
   JSON
   gcloud storage buckets update gs://ai-ta --lifecycle-file=lifecycle.json
   ```

   This replaces any lifecycle rules the bucket already has, so merge them first (`gcloud storage buckets describe gs://ai-ta --format="default(lifecycle_config)"`). Add an age rule on an `{org}/` prefix if an org's retention policy requires one.
5. **Model access.** Vertex reads blobs straight from the bucket (`gs://` file parts). That works in the same project; it was checked live on 2026-12-06.

Check the setup with `python scripts/v2_blob_smoke.py` (see its header). It reports each step and cleans up after itself.

## LTI 1.3 (v2)

AI-TA acts as an LTI 1.3 tool (ARCHITECTURE §7). The steps below are one-time setup for each deployment, then one registration for each LMS.

1. **Public URL.** Cloud Run terminates TLS, so the app cannot tell its own public origin. Set `AITA_PUBLIC_URL` with `--update-env-vars` (for example `AITA_PUBLIC_URL=https://ai-ta-xxxx.a.run.app`). The LTI `redirect_uri` must match the URL registered in the LMS character for character.
2. **Tool key.** AI-TA signs its grade, roster and Deep Linking messages to the LMS with this key, so those features need it. Generate the key, store it in Secret Manager, and let the runtime account read it:

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out lti-tool.pem
   gcloud secrets create lti-tool-key --data-file=lti-tool.pem --project=ai-ta-486602
   gcloud secrets add-iam-policy-binding lti-tool-key --project=ai-ta-486602 \
     --member=serviceAccount:326056429620-compute@developer.gserviceaccount.com \
     --role=roles/secretmanager.secretAccessor
   # then deploy with --update-env-vars LTI_TOOL_KEY_SECRET=projects/ai-ta-486602/secrets/lti-tool-key/versions/latest
   ```

   To rotate the key, add a secret version that contains the new PEM followed by the old one. The first key signs, and both are published at `/v2/lti/jwks`. Drop the old key once the LMSs have refreshed their copy of the JWKS. For local runs, `LTI_TOOL_PRIVATE_KEYS` can hold the PEM text directly.
3. **Firestore TTL.** Login states and launch nonces are short-lived. Let Firestore delete them. Pass the service's `FIRESTORE_DATABASE_ID`: the project has no `(default)` database (production uses `ai-ta`), and without `--database` the command fails with "Requested database was not found":

   ```bash
   gcloud firestore fields ttls update expires_at --collection-group=lti_states --enable-ttl --database=ai-ta --project=ai-ta-486602
   gcloud firestore fields ttls update expires_at --collection-group=lti_nonces --enable-ttl --database=ai-ta --project=ai-ta-486602
   ```

4. **In the LMS.** In Moodle, go to Site administration → Plugins → External tool → Manage tools → configure a tool manually. Use the URLs from `GET /v2/lti/config`:
   - Tool URL: `…/v2/lti/launch`
   - Initiate login URL: `…/v2/lti/login`
   - Redirection URI: `…/v2/lti/launch`
   - Public key type: Keyset URL, set to `…/v2/lti/jwks`
   - LTI version: 1.3

   Tick "share launcher's name" and "share email" if you want real identities. Moodle then shows its issuer (platform ID), client ID, deployment ID and its auth, token and keyset URLs.
5. **Register the LMS in AI-TA** as a platform admin. `email_domains` lists the domains whose LMS emails are trusted as AI-TA identities. Users with any other email, or with no email, get a synthetic `lti-…@lti.local` id. `org_id` is the org that receives the courses instructors create from the LMS.

   ```bash
   curl -X POST "$AITA/v2/platform/lti/registrations" -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H 'Content-Type: application/json' -d '{
       "name": "IISc Moodle", "issuer": "https://moodle.iisc.ac.in", "client_id": "…",
       "auth_login_url": "https://moodle.iisc.ac.in/mod/lti/auth.php",
       "auth_token_url": "https://moodle.iisc.ac.in/mod/lti/token.php",
       "jwks_url": "https://moodle.iisc.ac.in/mod/lti/certs.php",
       "deployment_ids": ["1"], "org_id": "iisc", "email_domains": ["iisc.ac.in"]}'
   ```

In Moodle, also enable the Assignment and Grade Services, Names and Role Provisioning, and Deep Linking options for the tool. See docs/v2/MOODLE_DEV.md for the complete tool form.

The first time an instructor launches the tool from an LMS course, they can create an AI-TA course or link an existing one. Students who launch before that see a "not set up yet" page. After the course is set up, each launch shows a one-time connect key that the notebook client exchanges for a token.

## GitHub access for projects (v2)

Students submit a project as a PDF write-up plus a GitHub repository (ARCHITECTURE §9.5). When they submit, AI-TA reads the repository through the GitHub API: it pins the commit and checks the outputs directory. When staff ask for AI review drafts, it reads the code, markdown and outputs.

- **Public repositories** need no setup. Without a token, though, GitHub allows only 60 API requests an hour from the service's address, and one review uses dozens. Set a token even if every repository is public.
- **Private repositories** (for example GitHub Classroom repositories in the course's organisation) can't be submitted without a token. Students get "AI-TA can't find …/… — ask your instructor".

**One-time setup, per course organisation.** The instructor or the organisation owner does steps 1 and 2; whoever deploys the service does step 3.

1. **Create a fine-grained personal access token** (GitHub → Settings → Developer settings → Fine-grained tokens):
   - Resource owner: the course organisation (for example `cp260-2027-perception`).
   - Repository access: *All repositories*, so it also covers repositories created later in the term.
   - Repository permissions: *Contents: Read-only*. *Metadata: Read-only* is added automatically. Nothing else.
   - Expiration: after the end of term.

   If the organisation requires approval for fine-grained tokens, an owner approves it under the organisation's Settings → Personal access tokens.
2. **Store it in Secret Manager** and let the runtime account read it:

   ```bash
   printf '%s' "github_pat_…" | gcloud secrets create aita-github-token --data-file=- --project=$PROJECT_ID
   gcloud secrets add-iam-policy-binding aita-github-token --project=$PROJECT_ID \
     --member=serviceAccount:$RUNTIME_SA --role=roles/secretmanager.secretAccessor
   ```

3. **Give it to the service** as the environment variable `AITA_GITHUB_TOKEN`. Use `--update-secrets`, which keeps the other variables (never `--set-env-vars`):

   ```bash
   gcloud run services update $SERVICE --region $REGION --project=$PROJECT_ID \
     --update-secrets AITA_GITHUB_TOKEN=aita-github-token:latest
   ```

   Do the same on staging and on production. Later redeploys keep the setting.

**Check it.** As a test student, submit a project with a private repository from the organisation. The submission should report the commit. Without the token it answers 422 "can't find".

**Rotating or more than one course.** To rotate the token, add a new secret version (`gcloud secrets versions add aita-github-token --data-file=-`) and redeploy, or run the update command again. The value is read when an instance starts. A token covers one organisation, and the service holds one token, so courses in different organisations need a token that covers all of them. A GitHub App per organisation would remove that limit; it is not built yet.

**Things to know:**
- The token can read every repository in the organisation, so a student could name a classmate's repository. The staff submissions list shows each submission's repository and flags any repository submitted by more than one student.
- AI-TA only reads repositories. It never writes to them.
- If GitHub refuses or rate-limits a request, students and staff get a "try again in a few minutes" message, and the service logs show the GitHub status.

## Releasing the notebook clients (v2)

Students install the panel from PyPI: `pip install jupyterlab-aita` for JupyterLab, or `%pip install aita-client` in Colab. Three packages are released together at one version: `aita-format`, `aita-client` and `jupyterlab-aita`. The workflow `.github/workflows/release-clients.yml` builds them, tests a clean install, and publishes them when a tag `clients-vX.Y.Z` is pushed (ARCHITECTURE §8.6).

**One-time setup (repository owner).** Publishing uses PyPI *trusted publishing*, so no API token is stored anywhere.

1. **PyPI account.** Have an account on [pypi.org](https://pypi.org) with two-factor authentication. For trial runs, also have one on [test.pypi.org](https://test.pypi.org) (a separate account).
2. **Pending publishers.** On PyPI, go to *Your account → Publishing → Add a new pending publisher* and add one entry for each project. Each entry has owner `amrutur`, repository `ai-ta` and workflow `release-clients.yml`. The environment is different for each package, because PyPI accepts a given repository, workflow and environment for only one pending project:

   | PyPI project name | Environment |
   |---|---|
   | `aita-format` | `pypi-aita-format` |
   | `aita-client` | `pypi-aita-client` |
   | `jupyterlab-aita` | `pypi-jupyterlab-aita` |

   The first upload creates the project and makes you its owner. A pending publisher does not reserve the name, so publish soon after adding it. On TestPyPI, use `testpypi-aita-format` and so on.
3. **GitHub environments (optional).** GitHub creates these environments the first time the workflow uses them. To guard publishing, create them yourself under *Settings → Environments* and set either of these on each `pypi-…` environment:
   - *Deployment branches and tags*: the tag pattern `clients-v*`;
   - *Required reviewers*: yourself. A release then needs three approvals, one per package.

**A trial run (optional).** Go to *Actions → release-clients → Run workflow*, with `publish: testpypi`. Then install from TestPyPI into a fresh environment, taking dependencies from PyPI:

```bash
python -m venv /tmp/t && /tmp/t/bin/pip install --index-url https://test.pypi.org/simple/ \
  --extra-index-url https://pypi.org/simple/ jupyterlab-aita
/tmp/t/bin/jupyter lab     # the speech-bubble tab is in the right sidebar
```

A run with `publish: none` only builds and tests.

**Each release.**

```bash
git pull                                    # on the branch the server runs: v2 until the cut-over, then main
python scripts/release_clients.py bump 0.1.1
git commit -am "clients 0.1.1" && git push
git tag clients-v0.1.1 && git push origin clients-v0.1.1
```

The workflow checks that the tag matches every package version, then builds, installs, tests and publishes. If you set required reviewers, approve each `pypi` job in the run. A version can be published only once. If a release goes wrong, bump the version and tag again; never reuse a number.

**Order with the server.** A client may use routes that only a newer server has. Deploy the server first, then release the clients that need it.

**Making old clients upgrade.** The server refuses notebook clients older than `clients.min_versions` in `config/platform-config.yaml`. They get 426 and a message with the pip command to run. To change the minimums:
- Raise them only when a server change breaks older clients, and only after the new clients are on PyPI.
- Change them in the file and redeploy, or put them in the operator file (`AITA_PLATFORM_CONFIG`).
- `GET /v2/version` shows the minimums the service is using.

## Staging service

Staging is a separate Cloud Run service that runs the branch under test before it reaches `main`. Production (`ai-ta`, built from `main`) is not touched. Staging has its own Firestore database and bucket, so test orgs, courses, launches and uploads never mix with production data. It uses the same runtime account, secrets, OAuth client and Vertex project as production.

The branch under test is set once, as `BRANCH` in step 1. It was `v2` when staging was set up; for a later branch, change `BRANCH` and keep the rest. The service name `ai-ta-v2` is only a name: it stays when the branch changes, because renaming the service changes its URL, and the OAuth client and the LMS tool registrations would have to change with it. The `/v2/...` paths in the commands below are the API version, not the branch.

Run these from a clean checkout of the branch under test.

### 1. Variables

```bash
export PROJECT_ID=ai-ta-486602 REGION=asia-south1 SERVICE=ai-ta-v2
export BRANCH=v2                    # the branch under test
export PROJECT_NUMBER=$(gcloud projects describe $PROJECT_ID --format='value(projectNumber)')
export RUNTIME_SA=$PROJECT_NUMBER-compute@developer.gserviceaccount.com
export STAGING_URL=https://$SERVICE-$PROJECT_NUMBER.$REGION.run.app   # Cloud Run's fixed URL form; checked in step 6
export STAGING_DB=ai-ta-staging STAGING_BUCKET=$PROJECT_ID-staging
export IMAGE=$REGION-docker.pkg.dev/$PROJECT_ID/cloud-run-source-deploy/$SERVICE
```

### 2. One-time resources

```bash
# Firestore database for staging (native mode, same region)
gcloud firestore databases create --database=$STAGING_DB --location=$REGION --type=firestore-native --project=$PROJECT_ID

# TTLs for LTI login states and nonces, on the staging database
for c in lti_states lti_nonces; do
  gcloud firestore fields ttls update expires_at --collection-group=$c --enable-ttl \
    --database=$STAGING_DB --project=$PROJECT_ID
done

# Bucket, with browser-upload CORS and the _pending/ cleanup rule (it is new, so there are no rules to merge)
gcloud storage buckets create gs://$STAGING_BUCKET --location=$REGION --uniform-bucket-level-access --project=$PROJECT_ID
cat > /tmp/cors.json <<'JSON'
[{"origin": ["*"], "method": ["PUT", "GET"], "responseHeader": ["Content-Type"], "maxAgeSeconds": 3600}]
JSON
cat > /tmp/lifecycle.json <<'JSON'
{"rule": [{"action": {"type": "Delete"}, "condition": {"age": 1, "matchesPrefix": ["_pending/"]}}]}
JSON
gcloud storage buckets update gs://$STAGING_BUCKET --cors-file=/tmp/cors.json --lifecycle-file=/tmp/lifecycle.json
gcloud storage buckets add-iam-policy-binding gs://$STAGING_BUCKET \
  --member=serviceAccount:$RUNTIME_SA --role=roles/storage.objectAdmin

# URL signing: the runtime account signs as itself (shared with production; harmless to repeat)
gcloud iam service-accounts add-iam-policy-binding $RUNTIME_SA \
  --member=serviceAccount:$RUNTIME_SA --role=roles/iam.serviceAccountTokenCreator --project=$PROJECT_ID

# LTI tool key (shared by staging and, later, production)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out lti-tool.pem
gcloud secrets create lti-tool-key --data-file=lti-tool.pem --project=$PROJECT_ID
gcloud secrets add-iam-policy-binding lti-tool-key --project=$PROJECT_ID \
  --member=serviceAccount:$RUNTIME_SA --role=roles/secretmanager.secretAccessor
shred -u lti-tool.pem
```

The Firestore service account (`SERVICE_ACCOUNT_EMAIL`) reaches the new database if its role is granted at project level, which is the usual case. If calls to the staging service fail with `PermissionDenied`, grant it `roles/datastore.user` on the project.

### 3. OAuth redirect

In the Google Cloud Console, open APIs & Services → Credentials, then the OAuth client that production uses. Add `$STAGING_URL/callback` (written out in full) to **Authorised redirect URIs**. Browser sign-in, including the device flow's activation page, fails with `redirect_uri_mismatch` without it.

### 4. Environment

Copy production's environment and override what differs on staging:

```bash
gcloud run services describe ai-ta --region $REGION --format=json \
  | python scripts/v2_staging_env.py --url $STAGING_URL --database $STAGING_DB --bucket $STAGING_BUCKET \
      --lti-secret projects/$PROJECT_ID/secrets/lti-tool-key/versions/latest > env-staging.yaml
```

Read `env-staging.yaml` before deploying. It must still have `ADMIN_EMAIL` and the other production variables. The overrides are `FIRESTORE_DATABASE_ID`, `BUCKET_NAME`, `AITA_BLOB_BUCKET`, `AITA_PUBLIC_URL`, `OAUTH_REDIRECT_URI`, `ENABLE_V2` and `LTI_TOOL_KEY_SECRET`. If the script reports secret references, add the `--update-secrets` flags it prints to the deploy command. `.gitignore` keeps the file out of git.

### 5. Build and deploy

```bash
TAG=$(git rev-parse --short HEAD)
gcloud builds submit --tag $IMAGE:$TAG --project=$PROJECT_ID
gcloud run deploy $SERVICE --image $IMAGE:$TAG --region $REGION --project=$PROJECT_ID \
  --service-account $RUNTIME_SA --allow-unauthenticated --env-vars-file env-staging.yaml \
  --memory 2Gi --cpu 2 --timeout 300 --min-instances 0 --max-instances 2
```

A new service has no environment to lose, so this first deploy uses a complete env file.

### 6. Check

```bash
gcloud run services describe $SERVICE --region $REGION --format=json \
  | python -c 'import json,sys; print(json.load(sys.stdin)["metadata"]["annotations"]["run.googleapis.com/urls"])'
# must include $STAGING_URL (status.url shows only the older hashed URL; both reach the service)
gcloud run services logs read $SERVICE --region $REGION --limit 50                      # no startup errors
curl -s $STAGING_URL/v2/lti/config | python -m json.tool                               # the /v2 API is mounted
curl -s $STAGING_URL/v2/lti/jwks                                                        # one key: the tool key loaded
```

Use `$STAGING_URL` everywhere (OAuth client, LMS tool form), because it is the URL in `AITA_PUBLIC_URL`. If the list does not include it, set the URL it does include with `--update-env-vars AITA_PUBLIC_URL=<url>,OAUTH_REDIRECT_URI=<url>/callback` and update the OAuth client.

Then set up a platform-admin session and an org.

1. Start the device flow. This prints a sign-in link:

   ```bash
   DEVICE=$(curl -s -X POST $STAGING_URL/v2/auth/device -H 'Content-Type: application/json' -d '{"client": "curl"}')
   echo "$DEVICE" | python -c 'import json,sys; print(json.load(sys.stdin)["verification_uri_complete"])'
   DEVICE_CODE=$(echo "$DEVICE" | python -c 'import json,sys; print(json.load(sys.stdin)["device_code"])')
   ```

2. **Open the printed link in a browser.** Sign in with Google as `ADMIN_EMAIL`, press **Approve**, and wait for the "Connected" page. The next step fails with `KeyError: 'access_token'` if you skip this. The link is valid for a few minutes; if it expires, repeat step 1.

3. Exchange the device code for a token:

   ```bash
   export ADMIN_TOKEN=$(curl -s -X POST $STAGING_URL/v2/auth/token -d device_code=$DEVICE_CODE \
     | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
   ```

   If it fails, run the `curl` without the pipe to see the error. `authorization_pending` means step 2 is not finished yet.

4. Create an org. It is active at once, because you are a platform admin:

   ```bash
   curl -s -X POST $STAGING_URL/v2/orgs -H "Authorization: Bearer $ADMIN_TOKEN" \
     -H 'Content-Type: application/json' -d '{"org_id": "devorg", "name": "Dev org"}'
   ```

Check media uploads and Vertex access against the staging bucket:

```bash
GOOGLE_CLOUD_PROJECT=$PROJECT_ID AITA_BLOB_BUCKET=$STAGING_BUCKET python scripts/v2_blob_smoke.py \
  --token "$(gcloud auth print-access-token)" --sign-as $RUNTIME_SA
```

Signing as `$RUNTIME_SA` from your machine needs your own account to have Token Creator on the runtime account. Without it, the "signed URLs" check fails with `Permission 'iam.serviceAccounts.signBlob' denied`, and every other check's result still counts. To grant it (replace the email with your own):

```bash
gcloud iam service-accounts add-iam-policy-binding $RUNTIME_SA \
  --member=user:you@example.com --role=roles/iam.serviceAccountTokenCreator --project=$PROJECT_ID
```

The grant can take a few minutes to take effect, and signing fails with the same error until it does. It lets your account act as the runtime account (sign URLs and mint tokens for it). Once the check passes you can remove it; the server does not need it:

```bash
gcloud iam service-accounts remove-iam-policy-binding $RUNTIME_SA \
  --member=user:you@example.com --role=roles/iam.serviceAccountTokenCreator --project=$PROJECT_ID
```

For the LTI test against staging, see docs/v2/MOODLE_DEV.md, "Against the staging service".

### Redeploying staging

Redeploy when code on the branch under test changes. A docs-only change needs no redeploy. Run these from the repo, with the variables from step 1 set:

```bash
git checkout $BRANCH && git pull
git status            # must be clean: the build uploads your working tree, not the commit
TAG=$(git rev-parse --short HEAD)
gcloud builds submit --tag $IMAGE:$TAG --project=$PROJECT_ID
gcloud run deploy $SERVICE --image $IMAGE:$TAG --region $REGION --project=$PROJECT_ID
```

Do not pass `--env-vars-file` or `--set-env-vars` on a redeploy. Without them Cloud Run keeps the current environment; with them it replaces it, which is how production once lost its variables. To change one variable, add `--update-env-vars KEY=VALUE`.

Check the new revision:

```bash
gcloud run services logs read $SERVICE --region $REGION --limit 30   # no startup errors
curl -s $STAGING_URL/v2/lti/jwks                                     # responds, with one key
```

Then run any data migrations the new code needs (next section).

### Data migrations after a redeploy

Some changes need a one-off script against the database, run after the new revision is serving. Each runs once per database: staging (`$STAGING_DB`), and production (`ai-ta`) when v2 goes there. The scripts only report what they would change unless given `--apply`, and running one again is harmless. Run them from the repo, with your own credentials:

| Since | Script | Why | Run on |
|---|---|---|---|
| 2026-12-09 (71ea8a4, console step 1) | `scripts/v2_backfill_org_index.py` | `/v2/me` and the console's home page list a person's institutions from a per-user index. Memberships created before this change are not in it, so their holders would not see their institution. | staging: not yet; production: not yet |

```bash
TOKEN="$(gcloud auth print-access-token)"
python scripts/v2_backfill_org_index.py --project $PROJECT_ID --database $STAGING_DB --token "$TOKEN"           # report
python scripts/v2_backfill_org_index.py --project $PROJECT_ID --database $STAGING_DB --token "$TOKEN" --apply   # write
```

For production, use `--database ai-ta`. After a run with `--apply`, update the "Run on" column with the date, so the next deploy knows what is left.

To go back to an earlier build, deploy its tag. `gcloud artifacts docker tags list $IMAGE` lists the tags:

```bash
gcloud run deploy $SERVICE --image $IMAGE:<old-tag> --region $REGION --project=$PROJECT_ID
```

The service scales to zero, so leaving staging up costs only storage. To remove it: `gcloud run services delete $SERVICE --region $REGION`.
