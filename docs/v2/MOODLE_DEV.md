# Testing the LTI tool against Moodle in Docker

This guide covers the manual end-to-end test of the LTI integration. The automated tests (`tests/v2/test_lti*.py`) use a mock platform. This test runs a real Moodle on your machine and points it at a local AI-TA, which uses the staging database and bucket. It was run in full on 2026-12-06 with Moodle 4.5.17 and [moodle-docker](https://github.com/moodlehq/moodle-docker); menu names can differ slightly in other Moodle versions.

## 1. Addresses

The browser and the Moodle container must reach AI-TA at the same URL. AI-TA must reach Moodle too. The setup below uses:

| Who | Reaches | At |
|---|---|---|
| Browser | Moodle | `http://localhost:8000` |
| Browser, Moodle container | AI-TA | `http://host.docker.internal:8080` |
| AI-TA (on the host) | Moodle | `http://localhost:8000` |

If port 8000 is taken on your machine, pick another one with `MOODLE_DOCKER_WEB_PORT` (step 2) and use it everywhere this guide says 8000.

Linux needs two extra steps for this:

- Make `host.docker.internal` resolve on the host: `echo "127.0.0.1 host.docker.internal" | sudo tee -a /etc/hosts`.
- Make it resolve inside the container. Use the `local.yml` override in step 2.

## 2. Moodle

Run this next to the ai-ta repo (the commands assume `../ai-ta`):

```bash
git clone https://github.com/moodlehq/moodle-docker.git && cd moodle-docker
git clone -b MOODLE_405_STABLE --depth 1 https://github.com/moodle/moodle.git moodle
export MOODLE_DOCKER_WWWROOT=$PWD/moodle MOODLE_DOCKER_DB=pgsql MOODLE_DOCKER_WEB_PORT=8000
cp config.docker-template.php moodle/config.php
cat > local.yml <<'YAML'
services:
  webserver:
    extra_hosts: ["host.docker.internal:host-gateway"]
YAML
bin/moodle-docker-compose up -d
bin/moodle-docker-wait-for-db
bin/moodle-docker-compose exec webserver php admin/cli/install_database.php \
  --agree-license --fullname="AI-TA dev" --shortname="aitadev" --summary="dev" \
  --adminpass="test" --adminemail="admin@example.com"
```

Then set up the test site:

```bash
cp ../ai-ta/scripts/moodle_dev/aita_*.php moodle/
bin/moodle-docker-compose exec webserver php aita_setup.php
```

`aita_setup.php` does the following (it is safe to run again). It finds the course by its short name, `CP260` by default. If you rename the course in Moodle, pass the new short name to both helpers (`php aita_setup.php "<short name>"`, `php aita_unenrol.php s2 "<short name>"`); otherwise `aita_setup.php` creates a second course.

- It clears Moodle's **cURL blocked hosts** list and its **allowed ports** list. By default Moodle blocks private addresses and calls only ports 80 and 443, so it could not fetch AI-TA's keyset at `host.docker.internal:8080`. Do this in development only. (In the UI: Site administration → General → Security → HTTP security.)
- It creates the course **CP260** and the users `prof` (teacher), `s1` and `s2` (students), all with password `Test-1234` and emails `<username>@example.com`, and enrols them.

Moodle's admin account is `admin` with password `test`, at <http://localhost:8000/login/index.php>. Use a private browser window per user to switch between the teacher and the students.

## 3. AI-TA

The local server uses the staging database and bucket, so the test data never reaches production. It needs `env-staging.yaml` (docs/DEPLOYMENT.md, "Staging service", step 4) and fresh local credentials:

```bash
gcloud auth application-default login
scripts/v2_local_staging.sh
```

The script takes the staging environment and changes only what differs on a laptop: plain http, `AITA_PUBLIC_URL=http://host.docker.internal:8080`, and the localhost OAuth callback. The tool key comes from Secret Manager, as on staging. Check that Moodle can reach the server:

```bash
docker exec moodle-docker-webserver-1 curl -s -o /dev/null -w '%{http_code}\n' http://host.docker.internal:8080/v2/lti/jwks   # 200
```

## 4. Register the tool in Moodle

As `admin`, go to Site administration → Plugins → Activity modules → External tool → Manage tools, and choose **configure a tool manually**. Fill in:

| Field | Value |
|---|---|
| Tool name | AI-TA |
| Tool URL | `http://host.docker.internal:8080/v2/lti/launch` |
| LTI version | LTI 1.3 |
| Public key type | Keyset URL |
| Public keyset | `http://host.docker.internal:8080/v2/lti/jwks` |
| Initiate login URL | `http://host.docker.internal:8080/v2/lti/login` |
| Redirection URI(s) | `http://host.docker.internal:8080/v2/lti/launch` |
| Tool configuration usage | Show in activity chooser and as a preconfigured tool |
| Default launch container | New window. AI-TA also works in an iframe, but a new window keeps the browser session. |
| Supports Deep Linking | ticked; Content Selection URL `http://host.docker.internal:8080/v2/lti/launch` |
| Services → IMS LTI Assignment and Grade Services | Use this service for grade sync and column management |
| Services → IMS LTI Names and Role Provisioning | Use this service to retrieve members' information as per privacy settings |
| Privacy → Share launcher's name / email, Accept grades | Always |

Save the tool. In the tool list, click the list icon (**View configuration details**) on the AI-TA card. Moodle shows the Platform ID, Client ID and Deployment ID.

## 5. Register Moodle in AI-TA

You need a platform-admin token and an active org. The admin token from the staging setup (docs/DEPLOYMENT.md, "Staging service", step 6) works on the local server too: both use the same signing secret and the staging database, and the org `devorg` created there exists here. Tokens last 12 hours.

To sign in on the local server instead, `http://localhost:8080/callback` must be an authorised redirect URI of the OAuth client; otherwise Google answers `redirect_uri_mismatch`.

```bash
curl -X POST http://localhost:8080/v2/platform/lti/registrations \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{
  "name": "Docker Moodle", "issuer": "http://localhost:8000", "client_id": "<Client ID>",
  "auth_login_url": "http://localhost:8000/mod/lti/auth.php",
  "auth_token_url": "http://localhost:8000/mod/lti/token.php",
  "jwks_url": "http://localhost:8000/mod/lti/certs.php",
  "deployment_ids": ["<Deployment ID>"], "org_id": "devorg", "email_domains": ["example.com"]}'
```

Moodle accepts AI-TA's token requests with the token URL as the audience, so `auth_audience` is not needed.

## 6. Walk through

The teacher's and students' steps are in Moodle. The API calls use `$ADMIN_TOKEN` for staff actions (a platform admin passes the instructor checks) and the student's token for submissions. `C=http://localhost:8080/v2/courses/<ch>` below.

1. **Set up and link the course.** As `prof`, open CP260 and turn **Edit mode** on. Choose **Add an activity or resource** → AI-TA, and press **Select content**.
   - AI-TA asks to create or link a course. Create it. Its handle (`<ch>`, for example `devorg2027cp260`) is used below.
   - The assignment picker appears, empty at first. Publish an assignment: `POST $C/assignments` with `{"assignment_id": "hw1", "title": "…", "notebook": {…}, "publish": true}`. Then press Select content again.
   - Pick the assignment.
   - Check: Moodle fills in the title and a grade out of the assignment's points. After saving, the gradebook has a column for it.
2. **Student launch.** As `s1`, open the activity.
   - Check: the page shows the course, the role `student`, the assignment, and a connect key.
   - Redeem the key (it works once): `curl -X POST http://localhost:8080/v2/auth/token -d device_code=<key>`. Check that it returns a token for `s1@example.com`.
   - The Select-content launch does not carry the roster service; the first regular launch records it. Roster sync before that answers 409.
3. **Submit work.** As `s1`: `POST $C/assignments/hw1/submissions` with `{"notebook": {…}}`. Then grade as staff: `POST $C/assignments/hw1/grade` with `{}` (it streams progress).
4. **Release grades.** `POST $C/assignments/hw1/grades/release` with `{"release": true}`.
   - Check: the response has `lms.sent: ["s1@example.com"]`, and the Moodle gradebook shows the score.
   - Withdraw with `{"release": false}`. Check that the Moodle grade is cleared.
5. **Roster sync.** `POST $C/lti/roster-sync`.
   - Check: `s2` is added; the teacher and `s1` are unchanged.
   - Unenrol `s2` (`bin/moodle-docker-compose exec webserver php aita_unenrol.php s2`, or in the UI) and sync again. Check: `s2` is in `removed`.
   - Enrol `s2` again (`php aita_setup.php`) and sync. Check: `s2` is in `updated`, and is an active member again.
6. **Without deep linking.** Publish a second assignment (`hw2`). As `prof`, add an AI-TA activity without pressing Select content. Under **Show more…** → **Custom parameters**, enter `assignment_id=hw2`, and set the maximum grade. As `s1`, open it, redeem the new connect key, submit; then grade and release.
   - Check: the score lands in that activity's own column. The launch carries the column's address, and AI-TA records it for `hw2`.
   - For an assignment that no launch has named (say `hw3`, submitted through the API only), releasing creates a column in Moodle with resource id `hw3` and tag `aita`.
7. **Run the script:**

   ```bash
   python scripts/v2_lti_check.py --base http://host.docker.internal:8080 --token "$ADMIN_TOKEN" \
     --course <ch> --roster-sync --assignment hw1 --resend
   ```

   It exits 0 when the token request, roster read, grade-column listing and resend all succeed.

## Against the staging service

Run the walk-through locally first. After that, repeat it against the staging service (docs/DEPLOYMENT.md, "Staging service"). This checks the deployed configuration: `AITA_PUBLIC_URL`, the tool key from Secret Manager, TLS, and the Firestore TTLs.

Cloud Run must reach Moodle: it fetches Moodle's keyset on every launch and requests tokens for grades and rosters. A Moodle on `localhost` is not reachable from Cloud Run, so expose it with an HTTPS tunnel. Use one with a fixed hostname, because the address becomes the LTI issuer and must not change between runs. An ngrok free static domain works:

```bash
ngrok http 8000 --url=<your-name>.ngrok-free.app
```

Then make Moodle use that address. At the end of `moodle/config.php`, before `require_once`, add:

```php
$CFG->wwwroot = 'https://<your-name>.ngrok-free.app';
$CFG->sslproxy = true;
```

Open Moodle through the tunnel address from now on. Changes from the local setup:

- **No `host.docker.internal` steps.** The staging URL is public on port 443, so Moodle's default cURL lists allow it.
- **Tool form:** a new tool, with `$STAGING_URL/v2/lti/launch`, `…/login` and `…/jwks` in place of `http://host.docker.internal:8080/…`. `curl $STAGING_URL/v2/lti/config` prints them.
- **Registration in AI-TA:** use the tunnel address as the issuer and in the three Moodle URLs, for example `https://<your-name>.ngrok-free.app/mod/lti/token.php`. Register against `$STAGING_URL`.
- **Course in AI-TA:** create a new one (another course code) rather than linking the course from the local run. That course is still linked to `localhost:8000`, which Cloud Run cannot reach, so every roster sync would report an error and skip removals.
- **Activities from the local tool** stop working while Moodle uses the tunnel address, because their registration names the `localhost` issuer. Rename or hide them so students open the new ones.
- **Script:** `python scripts/v2_lti_check.py --base $STAGING_URL …`

To go back to the local setup, remove the two `$CFG` lines from `config.php` and purge Moodle's caches (`php admin/cli/purge_caches.php`).

If ngrok's browser warning page appears on launches, it appears only for browser visits; server-to-server calls from Cloud Run are not affected.

## Troubleshooting

- **"The LMS refused a service token"**
  - If the error mentions the keyset, Moodle could not fetch AI-TA's keyset. Check Moodle's cURL blocked hosts and allowed ports, and the `local.yml` override.
  - If it mentions `aud`, Moodle expects a different audience. Set `auth_audience` on the registration.
- **The launch says "not an AI-TA URL".** The Tool URL host must match `AITA_PUBLIC_URL`.
- **Synthetic `lti-…@lti.local` users.** The email domain is not in the registration's `email_domains`, or Moodle's privacy setting withholds emails.
- **Local sign-in: "No state found in session".** Google returned to a different server than the one that started the sign-in, usually because `OAUTH_REDIRECT_URI` came from `.env`. `scripts/v2_local_staging.sh` sets it explicitly.
- **Roster sync answers 409 right after linking.** No regular launch has happened yet, so the roster service address is not known. Open any AI-TA activity once.
