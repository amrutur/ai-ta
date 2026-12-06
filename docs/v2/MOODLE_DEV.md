# Testing the LTI tool against Moodle in Docker

This guide covers the manual end-to-end test for phase 6. The automated tests (`tests/v2/test_lti*.py`) use a mock platform. This test runs a real Moodle on your machine and points it at a local AI-TA. It was written for Moodle 4.5 with [moodle-docker](https://github.com/moodlehq/moodle-docker); menu names can differ slightly in other versions.

## 1. Addresses

The browser and the Moodle container must reach AI-TA at the same URL. AI-TA must reach Moodle too. The setup below uses:

| Who | Reaches | At |
|---|---|---|
| Browser | Moodle | `http://localhost:8000` |
| Browser, Moodle container | AI-TA | `http://host.docker.internal:8080` |
| AI-TA (on the host) | Moodle | `http://localhost:8000` |

Linux needs two extra steps for this:

- Make `host.docker.internal` resolve on the host: `echo "127.0.0.1 host.docker.internal" | sudo tee -a /etc/hosts`.
- Make it resolve inside the container. Use the `local.yml` override in step 2.

## 2. Moodle

```bash
git clone https://github.com/moodlehq/moodle-docker.git && cd moodle-docker
git clone -b MOODLE_405_STABLE --depth 1 https://github.com/moodle/moodle.git moodle
export MOODLE_DOCKER_WWWROOT=$PWD/moodle MOODLE_DOCKER_DB=pgsql
cp config.docker-template.php moodle/config.php
cat > local.yml <<'YAML'
services:
  webserver:
    extra_hosts: ["host.docker.internal:host-gateway"]
YAML
bin/moodle-docker-compose up -d
bin/moodle-docker-wait-for-db
bin/moodle-docker-compose exec webserver php admin/cli/install_database.php \
  --agree-license --fullname="AI-TA dev" --shortname="aitadev" \
  --adminpass="test" --adminemail="admin@example.com"
```

Sign in at <http://localhost:8000> as `admin` with password `test`. Then:

1. **Allow calls to the local AI-TA.** Go to Site administration → General → Security → HTTP security. Clear **cURL blocked hosts list**. By default it blocks private addresses, so Moodle could not fetch AI-TA's keyset. Do this in development only.
2. **Create users.** Create a teacher (`prof@example.com`) and two students (`s1@example.com`, `s2@example.com`).
3. **Create a course** (short name `CP260`) and enrol the users in it.

## 3. AI-TA

Generate a tool key and run the server as in the README, with v2 enabled:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/lti-dev.pem
ENABLE_V2=1 PORT=8080 AITA_PUBLIC_URL=http://host.docker.internal:8080 \
LTI_TOOL_PRIVATE_KEYS="$(cat /tmp/lti-dev.pem)" python src/api_server.py
```

`curl http://host.docker.internal:8080/v2/lti/config` prints the URLs to enter in Moodle.

## 4. Register the tool in Moodle

Go to Site administration → Plugins → Activity modules → External tool → Manage tools, and choose **configure a tool manually**. Fill in:

| Field | Value |
|---|---|
| Tool URL | `http://host.docker.internal:8080/v2/lti/launch` |
| LTI version | LTI 1.3 |
| Public key type | Keyset URL |
| Public keyset | `http://host.docker.internal:8080/v2/lti/jwks` |
| Initiate login URL | `http://host.docker.internal:8080/v2/lti/login` |
| Redirection URI(s) | `http://host.docker.internal:8080/v2/lti/launch` |
| Supports Deep Linking | ticked; Content Selection URL `http://host.docker.internal:8080/v2/lti/launch` |
| Default launch container | New window. AI-TA also works in an iframe, but a new window keeps the browser session. |
| IMS LTI Assignment and Grade Services | Use this service for grade sync and column management |
| IMS LTI Names and Role Provisioning | Use this service to retrieve members' information as per privacy settings |
| Share launcher's name / email | Always |

Save the tool, then open its **View configuration details**. Moodle shows the Platform ID, Client ID, Deployment ID and its URLs.

## 5. Register Moodle in AI-TA

You need a platform-admin token. Get one through the device flow (`/v2/auth/device`, then `/v2/auth/activate`) as the `ADMIN_EMAIL` user. Make sure an active org exists (for example `devorg`). Then register Moodle:

```bash
curl -X POST http://host.docker.internal:8080/v2/platform/lti/registrations \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{
  "name": "Docker Moodle", "issuer": "http://localhost:8000", "client_id": "<Client ID>",
  "auth_login_url": "http://localhost:8000/mod/lti/auth.php",
  "auth_token_url": "http://localhost:8000/mod/lti/token.php",
  "jwks_url": "http://localhost:8000/mod/lti/certs.php",
  "deployment_ids": ["<Deployment ID>"], "org_id": "devorg", "email_domains": ["example.com"]}'
```

## 6. Walk through

Steps 1 to 6 are done in Moodle and AI-TA. Step 7 is the script.

1. **Set up and link the course.** As the teacher, open CP260 and turn editing on. Choose Add an activity → External tool, pick the AI-TA tool, and press **Select content**.
   - AI-TA asks to create or link a course. Create it.
   - The assignment picker appears. If it is empty, publish an assignment first (`POST /v2/courses/{ch}/assignments` as the teacher), then press Select content again.
   - Pick the assignment.
   - Check: Moodle fills in the activity with a grade item "out of" the assignment's points.
2. **Student launch.** As `s1`, open the activity.
   - Check: the page shows the course, the role `student`, and a connect key.
   - Redeem the key: `curl -X POST host.docker.internal:8080/v2/auth/token -d device_code=<key>`. Check that it returns a token for `s1@example.com`.
3. **Submit work.** As `s1`, submit through the API with that token. Then grade as the teacher.
4. **Release grades.** Run `POST …/grades/release`.
   - Check: the response has `lms.sent: ["s1@example.com"]`.
   - Check: the Moodle gradebook shows the score.
   - Withdraw the release (`{"release": false}`). Check that the Moodle grade is cleared.
5. **Roster sync.** Run `POST /v2/courses/{ch}/lti/roster-sync`.
   - Check: `s2` and the teacher appear as members.
   - Unenrol `s2` in Moodle and sync again. Check: `s2` is marked removed.
6. **Without deep linking.** Add an activity by choosing the tool directly, with custom parameter `assignment_id=<aid>`. Release grades again.
   - Check: AI-TA finds or creates the grade column itself, using `resourceId` = the assignment id.
7. **Run the script** with the teacher's token (from a launch's connect key):

   ```bash
   python scripts/v2_lti_check.py --base http://host.docker.internal:8080 --token "$TOKEN" \
     --course <ch> --roster-sync --assignment <aid> --resend
   ```

   It exits 0 when the token request, roster read, grade-column listing and resend all succeed.

## Against the staging service

Run the walk-through locally first. After that, repeat it against the staging service (docs/DEPLOYMENT.md, "Staging service for v2"). This checks the deployed configuration: `AITA_PUBLIC_URL`, the tool key from Secret Manager, TLS, and the Firestore TTLs.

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

- **No `host.docker.internal` steps.** The staging URL is public, so leave the cURL blocked hosts list at its default.
- **Tool form:** use `$STAGING_URL/v2/lti/launch`, `…/login` and `…/jwks` in place of `http://host.docker.internal:8080/…`. `curl $STAGING_URL/v2/lti/config` prints them.
- **Registration in AI-TA:** use the tunnel address as the issuer and in the three Moodle URLs, for example `https://<your-name>.ngrok-free.app/mod/lti/token.php`. Register against `$STAGING_URL` with the admin token from the staging setup.
- **Script:** `python scripts/v2_lti_check.py --base $STAGING_URL …`

If ngrok's browser warning page appears on launches, it appears only for browser visits; server-to-server calls from Cloud Run are not affected.

## Troubleshooting

- **"The LMS refused a service token"**
  - If the error mentions the keyset, Moodle could not fetch AI-TA's keyset. Check the cURL blocked hosts list and the `local.yml` override.
  - If it mentions `aud`, Moodle expects a different audience. Set `auth_audience` on the registration.
- **The launch says "not an AI-TA URL".** The Tool URL host must match `AITA_PUBLIC_URL`.
- **Synthetic `lti-…@lti.local` users.** The email domain is not in the registration's `email_domains`, or Moodle's privacy setting withholds emails.
