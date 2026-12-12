# AI-TA v2 Architecture

Status: draft, 2026-12-05. Branch `v2`. Companion: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## 1. Goals

1. **Four user classes with clear boundaries.** Developer, platform operator, instructor (and TA), student.
2. **A side-panel tutor, everywhere it's possible.** In JupyterLab (local or JupyterHub), a sidebar chat sits beside the notebook (VS Code / Claude-style: conversation above, input box below). It sees the live notebook and the student's current question. In Colab, which has no extension API, a single in-notebook chat widget gives the same multi-turn conversation. VS Code gets a panel in a later phase. All clients render the same server-side conversation.
3. **Open formats.** Read assignments written for nbgrader (cell metadata, schema v3) and Otter-Grader, as well as today's `**Q1**` / `##Ans` markers.
4. **LMS integration through LTI 1.3**, with Moodle first. The LMS owns course rosters, enrollment and the gradebook. AI-TA owns tutoring, rubrics and AI grading.
5. **Resilience to model churn.** This is already done in `model_registry.py`: roles map to fallback chains.
6. **Don't break v1.** Existing Colab notebooks and `/assist`, `/eval` and the other v1 endpoints keep working during the transition.
7. **Lean per-turn traffic and rich media.** Clients send only what changed in the student's cells. Media (images, video, audio, LiDAR) is uploaded once into a content-addressed store, and instructor media is prepared at publish time (§15).
8. **Ready for adaptivity.** Adaptive questions and content are not built in v2.0. But v2.0 records the data and keeps the extension points they need (§14), so they can be added without a redesign.

Non-goals for v2.0: running student code server-side (autograding with hidden tests), and our own payment UI. v2.0 records usage so billing can follow.

## 2. User classes and what each one controls

| Class | Identity | Where they work | Controls |
|---|---|---|---|
| **Developer** | GitHub | This repo, CI | Code, default prompts, `DEFAULT_CHAINS`, schema migrations. Has no runtime privileges. |
| **Platform deployer** (operator) | `platform_admin` role | Cloud Run/GCP console, web console, `/v2/platform/*` | Runs the installation as a service for institutions: model registry, global limits, onboarding orgs, LTI registrations, plans/quotas, usage reports |
| **Org admin** | `org_admin` on an org | Web console, `/v2/orgs/{org}/*` | Represents one institution: approves its instructors, sees org usage, sets institution policies (allowed models, course defaults, media limits, students' own agents, e-mail domains) that courses inherit and can only narrow. Platform admins can do everything an org admin can. |
| **Instructor / TA** | `instructor` / `ta` membership on a course | Web console, notebook client, LMS | Course settings, enrollment approval (when not LTI-managed), assignments/rubrics, prompts, grading review, grade release |
| **Student** | `student` membership on a course | Notebook client, LMS, web console | Ask the tutor, submit, view grades, request regrade |

The web console (phase 8) is one site at `/console` for every runtime role. It calls the same `/v2` API with the browser session, so authorization stays in the API. [ROLES.md](ROLES.md) lists each role's actions and their status.

**As built (phase 8, step 1).** `src/v2/console.py` serves one page shell for every `/console/...` path and the files in `src/v2/console_static/`: plain ES modules, with no build step, rendering through a small DOM builder that only ever sets text. A signed-out visitor is sent to Google sign-in (`/login?next=…`) and comes back to the same page. LTI launches set the same session, so they work too. The pages send `X-AITA-Console: 1` on writes, which `authz.check_session_write` requires for any cookie-authenticated `POST`, `PUT`, `PATCH` or `DELETE`, along with a matching `Origin`. The shell has a strict Content-Security-Policy (same-origin scripts, styles and connections only; no framing). Assets revalidate by ETag, because modules import each other by plain URL. `/v2/me` also returns the person's orgs (role, membership status and the org's own status) from a per-user index (`users/{email}/orgs/{org}`) written by `set_org_member`. Org memberships created before this change are added by `scripts/v2_backfill_org_index.py`, run once per database. The home page has one section per role the person holds. Course and institution pages are placeholders until steps 3–5.

**As built (phase 8, step 2).** *Platform* has six tabs over `/v2/platform/*`: institutions (approve, suspend, plan and quota, pending requests first), admins (the `ADMIN_EMAIL` admin is listed and can't be removed here), LMS connections (the tool settings to enter in the LMS, registration with Moodle URLs derived from the issuer, a key check that fetches the LMS's JWKS, disable), models, limits (default token quota, platform media limits) and usage by month. Model chains are saved to `platform/config.model_registry` after each model is probed. Every instance applies them within the platform-config cache lifetime, because `get_llm` calls `model_registry.sync_overrides` with the cached document; previously only the instance that saved them changed until a restart. Only values that differ from the shipped defaults are stored, for both chains and media limits.

**As built (phase 8, step 3).** Anyone signed in can register an institution at `/console/orgs/new` (it starts pending). Instructors join through `/console/orgs/{org}/join`, which reads only the name and status from `GET /v2/orgs/{org}/public`. A person who was declined or removed may ask again. The org admin's page has four tabs: *Instructors* (the join link, the approval queue, roles, removal, direct adds; people outside the institution's e-mail domains are marked), *Courses* (`GET /v2/orgs/{org}/courses`), *Usage* (the month's tokens against the quota, by course and by use) and *Policies*. Policies live on the org document as `policies` (`src/v2/org_policy.py`): `course_defaults` (enrolment mode and tutor on or off, used by `new_course` when the creator doesn't choose), `allow_student_agents` (when false, uploading or editing an assignment to allow students' own agents is refused), `media_limits` (an override that may only lower the platform's values and narrow its types; `PUT /v2/orgs/{org}/policies` checks this) and `email_domains`. Media limits now layer as: shipped file, then platform config, then the org's policy, then the course's override.

**As built (phase 8, step 4).** `console_static/course.js` holds the course pages. Instructors with an active membership in an active institution create courses at `/console/courses/new`. The course page is the course's home: its *Overview* shows the description and links (`courses/{ch}.description`, `links`) and the announcements (`announcements`, newest first, at most 50), all in markdown rendered by `console_static/markdown.js`, which builds DOM nodes and allows only `http(s):` and `mailto:` links. Staff get *Assignments*, *Members* and (instructors) *Settings* tabs, and an assignment page with *Submissions* (grading streams NDJSON through `apiStream`), *Conversations* and *Questions*. **Join links:** `POST /v2/courses/{ch}/join-link` creates, turns off, turns on or re-issues a random code stored as `courses/{ch}.join = {code, enabled}` and indexed at `join_codes/{code}`. `GET /v2/join/{code}` tells a signed-in person what the course is and where they stand, and `POST /v2/join/{code}` enrols them under the course's mode. Once a course has a join link, `POST /v2/courses/{ch}/enroll` needs the code (body `{code}`), and turning the link off stops self-enrolment; courses without a link enrol by handle as before, so v1 and API clients are unchanged.

**As built (phase 8, step 5).** `console_static/student.js` holds the student pages. For students, `GET /v2/courses/{ch}/assignments` lists published *and closed* assignments (closed ones keep their grades visible), each with `my_submission`: the same view as `GET …/submissions/me`, so an unreleased grade stays hidden. The assignment page (`/console/courses/{ch}/assignments/{aid}`, the same path staff use) offers the stamped notebook download, steps for JupyterLab and Colab (Colab cannot open a URL that needs the AI-TA session, so the student uploads the file), and a **connect key** from `POST /v2/me/connect-key`: an already-approved device code, as the LMS launch page issues (`device_auth.issue_connect_key`, `client: console`). Only a browser session may ask for one, so a notebook's bearer token cannot mint fresh sign-ins for itself. Students also see their own conversations on the thread page, without the staff progress notes.

Configuration is split three ways by owner:

- **Deployment config** (env vars, Secret Manager): GCP project, OAuth client, signing keys, LTI tool private key. Owned by the operator and changed by redeploying.
- **Platform runtime config** (Firestore `platform/config`): model registry, default quotas, feature flags. Owned by the operator and changed through the API.
- **Course config** (Firestore `courses/{ch}`): model preference, prompts, rate limits, tutor on/off. Owned by the instructor.

## 3. Component view

```mermaid
flowchart LR
  subgraph Clients
    C1[Colab notebook<br/>aita-client chat widget]
    C2[JupyterLab / Hub<br/>jupyterlab-aita side panel]
    C3[VS Code notebook<br/>aita-client; panel later]
    LMS[Moodle / Canvas<br/>LTI 1.3 platform]
    DASH[Instructor & platform<br/>dashboards]
  end
  subgraph "AI-TA server (Cloud Run)"
    V1[v1 routes<br/>api_server.py]
    V2[v2 routers<br/>src/v2/]
    LTI[LTI 1.3 tool<br/>src/v2/lti/]
    CORE[services: threads, tutoring, grading,<br/>RAG, usage ledger, interaction log]
    REG[model_registry]
    FMT[aita_format<br/>parse nbgrader / otter / legacy]
  end
  subgraph GCP
    FS[(Firestore)]
    GCS[(Cloud Storage)]
    VX[Vertex AI Gemini]
  end
  C1 & C2 & C3 -->|Bearer JWT| V2
  C1 -.legacy.-> V1
  LMS -->|OIDC launch, JWT| LTI
  LTI -->|AGS scores, NRPS roster| LMS
  DASH --> V2
  V1 & V2 & LTI --> CORE --> REG --> VX
  V2 --> FMT
  CORE --> FS & GCS
```

## 4. Repository layout (monorepo)

```
ai-ta/
├── src/                      # server (unchanged location, so the Dockerfile and deploy keep working)
│   ├── api_server.py         # v1 routes; mounts the v2 router
│   ├── model_registry.py
│   └── v2/
│       ├── app.py            # APIRouter("/v2") assembly
│       ├── authz.py          # roles, require_* dependencies
│       ├── store.py          # Firestore access for v2 entities
│       ├── device_auth.py    # OAuth-style device flow for notebook clients
│       ├── routes_*.py       # platform, orgs, courses, assignments, tutor, submissions
│       ├── usage.py          # token usage ledger
│       └── lti/              # LTI 1.3 tool: login, launch, jwks, deep linking, AGS, NRPS
├── packages/
│   ├── aita-format/          # pure-Python notebook format library (no GCP deps)
│   ├── aita-client/          # Python client: auth, API, Colab chat widget, plain-Jupyter/VS Code fallback
│   ├── jupyterlab-aita/      # JupyterLab 4 extension (TypeScript): tutor side panel
│   └── jupyter-ai-aita/      # optional Jupyter AI persona for sites already running Jupyter AI
├── tests/                    # server tests (existing + tests/v2)
└── docs/v2/
```

`aita-format` is the reason for the monorepo. The server, the client and the persona all parse notebooks the same way, so changes to the format, the protocol and the client land in one PR. The server installs it from the local path (`pip install ./packages/aita-format`). Clients get it from PyPI or as a git subdirectory install.

## 5. Identity, roles and authorization

### 5.1 Identities
A user is keyed by lower-cased email (`users/{email}`), which stays compatible with v1 data keyed by Gmail. A user can arrive in three ways:

1. **Google sign-in** (existing `/login`).
2. **Device flow** for notebook clients (5.3).
3. **LTI launch**. The LMS asserts identity. We store `(issuer, sub)` → email in `lti_users`. When the LMS withholds the email, we use a synthetic `lti-{hash}@lti.local` id and the instructor can link it to a real account later.

### 5.2 Roles
- Platform level: `users/{email}.platform_roles ⊇ {"platform_admin"}`. `ADMIN_EMAIL` stays as a bootstrap admin.
- Org level: `orgs/{org}/members/{email}.role ∈ {org_admin, instructor}`. Only approved org instructors can create courses.
- Course level: `courses/{ch}/members/{email}` holds `{role: instructor|ta|student, status: pending|active|removed, source: manual|roster|lti|legacy}`.
- **v1 compatibility:** the v1 fields `instructor_gmail`, `ta_gmail` and `Students/*` are read as implicit memberships, so existing courses work under v2 authorization without a migration.

FastAPI dependencies enforce roles: `require_platform_admin`, `require_org_role(org, ...)` and `require_course_role(ch, min_role)`, with ordering student < ta < instructor. Platform admins pass every check. **v2 fixes a v1 gap:** v1 `/assist` checks rate limits but not enrollment. In v2 the tutor requires an `active` student membership, unless the course sets `open_enrollment: true`.

### 5.3 Device flow for notebook clients
This replaces "copy the JWT from a web page" and works identically in Colab, Jupyter, VS Code and a terminal:

1. The client calls `POST /v2/auth/device` and gets `{device_code, user_code, verification_uri, interval, expires_in}`.
2. The client displays the link and code. The user opens `/v2/auth/activate?user_code=…`, signs in with Google (or arrives already signed in from an LTI launch), and approves.
3. The client polls `POST /v2/auth/token {device_code}`. The responses are `authorization_pending`, `slow_down` or `expired_token`, and finally `{access_token, expires_in}`.

Tokens are short-lived (12 h) HS256 JWTs carrying `{sub: email, name, iat, exp, aud: "aita-client"}`. Roles are looked up per request and never baked into the token, so revocation is immediate.

## 6. Assignment model (`aita_format`)

One normalized model that every reader produces:

```text
Assignment
  format: "nbgrader" | "otter" | "legacy"
  title, total_points
  preamble: str                      # context before the first question
  questions: [Question]
Question
  id: str                            # nbgrader grade_id / otter name / legacy "Q3"
  points: float
  prompt: str                        # question text (markdown/code source)
  context: str                       # cells between previous question and this one
  kind: "written" | "code"
  solution: str | None               # instructor notebook only
  rubric: [RubricComponent]          # {percent, text}; from legacy ##30%, or nbgrader/otter solution text
  answer: str | None                 # student notebook only
  outputs: Outputs                   # {text, error, images[{mime, data}]}
  tests: [str]                       # otter tests / nbgrader autograder tests (kept, not executed in v2.0)
  objectives: [str]                  # learning-objective ids (nbgrader/otter custom metadata or dashboard); see §14
```

Readers:
- **nbgrader v3:** `metadata.nbgrader`, with `grade_id`, `points`, `solution`, `grade`, `locked`, `task` and `schema_version`. A question is a `locked` markdown or `task` cell followed by its `solution` cell(s). Points come from `grade: true` cells; `### BEGIN SOLUTION`/`### END SOLUTION` delimit the solution inside a cell.
- **Otter:** raw (or ```otter fenced) cells containing `# BEGIN QUESTION` YAML (`name`, `points`), plus `# BEGIN/END SOLUTION`, `# BEGIN/END TESTS` and `# BEGIN/END PROMPT`.
- **Legacy:** `**Q<n>** (marks)`, `##Ans`, `##<n>%` components and `**Chat**`. This is a faithful port of `parse_notebook` from `colab_grading_client`.

`detect_format(nb)` picks the reader: nbgrader metadata first, then Otter markers, then legacy markers. An instructor can also force a format.

**Parsing moves to the server in v2.** Clients send the notebook JSON (with large outputs trimmed) and the question id, and the server parses it. The server can then fix parser bugs without redeploying any client, and the same code grades submissions.

## 7. LTI 1.3 tool

| Endpoint | Purpose |
|---|---|
| `GET/POST /v2/lti/login` | OIDC third-party login initiation: validate `iss`/`client_id`, store state+nonce, redirect to the platform auth URL |
| `POST /v2/lti/launch` | Validate `id_token` (platform JWKS, `aud`, `nonce`, `deployment_id`, `exp`), map context → course, roles → membership, then route by message type |
| `GET /v2/lti/jwks` | Tool public keys (for AGS/NRPS client assertions and Deep Linking responses) |
| Deep Linking | `LtiDeepLinkingRequest` → instructor picks an assignment → signed `LtiDeepLinkingResponse` creates the LMS activity, with a line item for AGS |
| AGS | After grading: `POST {lineitem}/scores` with a `client_credentials` token (JWT bearer assertion signed with the tool key) |
| NRPS | `GET context_memberships_url`, synced into `courses/{ch}/members` (source `lti`) |

Mapping:
- `(iss, deployment_id, context.id)` → `lti_contexts/{hash}` → `course_handle`. The first instructor launch from an unmapped context offers "create course" or "link to existing course".
- LIS roles: `…membership#Instructor` → instructor, `#TeachingAssistant` → ta, `#Learner` → student, `…institution/person#Administrator` → no course privilege.

Registrations live in `lti_registrations/{id}` (issuer, client_id, auth/token/JWKS URLs, deployment ids, org) and are managed by platform admins. Manual registration ships first; dynamic registration comes later.

**Library choice:** PyLTI1p3 hasn't had a release since 2022 and has no FastAPI adapter. We implement the protocol directly on PyJWT plus `cryptography`. Platform keys come from a small async JWKS cache rather than `PyJWKClient`, which fetches synchronously and would block the event loop.

From a launch, the student lands on a page with a one-time **connect key** and no second sign-in is needed. The key is a device code that is already approved, so a notebook client redeems it at `POST /v2/auth/token` like any other device code (§5.3).

### 7.1 As built (phases 5 and 6)

Code lives in `src/v2/lti/`: `keys.py`, `jwks.py`, `launch.py` and `routes.py` (phase 5), plus `services.py`, `ags.py`, `nrps.py` and `routes_course.py` (phase 6).

| Endpoint | Notes |
|---|---|
| `POST/GET/PATCH /v2/platform/lti/registrations[/{reg_id}]` | Platform admin only. `reg_id` is a hash of (issuer, client_id), so a duplicate returns 409. URLs must be https; http is allowed only for localhost. `status: disabled` stops both login and launch. |
| `GET /v2/lti/config` | Lists the URLs to enter in the LMS: login, launch/redirect and JWKS. |
| `GET\|POST /v2/lti/login` | Finds the active registration by `iss` (and `client_id`). Checks any `lti_deployment_id` hint, and requires `target_link_uri` to be on this tool's host. Stores `lti_states/{state}` and redirects with `response_mode=form_post` and `prompt=none`. |
| `POST /v2/lti/launch` | Runs the checks below. Handles `LtiResourceLinkRequest` and `LtiDeepLinkingRequest` (instructors only). |
| `POST /v2/lti/setup` | The page shown on an instructor's first launch from an unmapped context posts here, either to create a course or to link one. It carries a signed setup ticket (HS256, `lti.setup_ticket_ttl_s`), so it works without cookies inside an LMS iframe. |
| `GET /v2/lti/jwks` | Publishes the tool keys. The first key in `LTI_TOOL_PRIVATE_KEYS` (or in the Secret Manager version `LTI_TOOL_KEY_SECRET`) signs; every key is published. Each `kid` is the key's RFC 7638 thumbprint. Keys must be RSA of at least 2048 bits. |

Launch checks, in order:

1. The state exists, is used once and is unexpired.
2. The token's `iss` matches the state, and the registration is active.
3. The algorithm is RS256, RS384 or RS512.
4. The signature verifies against the platform JWKS. A cached JWKS is kept for `lti.jwks_cache_s`. An unknown `kid` triggers a refetch, but at most once per `lti.jwks_refresh_min_s`.
5. `aud` contains the client id, and `azp` is the client id whenever it is present or `aud` has more than one entry.
6. `exp` and `iat` are within `lti.clock_skew_s`.
7. The nonce equals the state's nonce and is used once. `lti_nonces/{hash}` is written with an atomic create.
8. The version is `1.3.0`, and the deployment id is registered.

The state cookie is set at login. It is checked only when `lti.require_state_cookie` is set, because third-party-cookie blocking would break iframe launches.

Identity rules:

- An LMS email becomes the AI-TA identity only when its domain is in the registration's `email_domains` (`*` trusts every domain) and it is not a platform admin. Platform admins sign in with Google.
- In every other case, including a withheld email, the user gets a stable `lti-{hash}@lti.local` id.
- The `(iss, sub)` → email mapping, once made, does not change.
- A launch signs the browser session in as that identity.

Membership rules:

- A launch upserts `courses/{ch}/members/{email}` with `source: lti`, `lti_sub` and `lti_issuer`.
- It never lowers an active role granted in AI-TA: manual, roster or legacy.
- It never re-activates a member that staff removed. A member that roster sync removed (`removed_by: lms`) comes back when the LMS lists them again. A staff edit clears that mark.
- Institution roles grant nothing.

Contexts and courses:

- A course created from a launch goes in the registration's `org_id`, with `enrollment_mode: lti`.
- Linking an existing course is limited to courses the instructor teaches in that org, and sets `lti_managed`.
- `lti_contexts` records the NRPS and AGS URLs and the granted AGS scopes from each launch.

### 7.2 LTI Advantage (phase 6)

**Service tokens.** AI-TA gets a token from the registration's `auth_token_url` with the `client_credentials` grant. The client assertion is an RS256 JWT signed with the first tool key: `iss` and `sub` are the client id, `aud` is the token URL (or the registration's `auth_audience`), it lives 5 minutes, and it carries a `jti`. Tokens are cached per (registration, scopes) until 60 s before they expire. A 401 from a service drops the token and retries once. Without a tool key, every service call and Deep Linking refuse with a clear message.

**Deep Linking.**

1. The instructor presses "Select content" in the LMS.
2. AI-TA shows the course's published assignments. An unmapped context runs the create-or-link step first.
3. `POST /v2/lti/deep-link`, carrying a signed ticket, returns an auto-posting form to `deep_link_return_url`. The form holds an `LtiDeepLinkingResponse` JWT: `iss` is the client id, `aud` is the platform issuer, plus a nonce, the deployment id and the echoed `data`.
4. Each content item is an `ltiResourceLink` to `/v2/lti/launch` with `custom.assignment_id`. When the assignment has points, the item also carries a `lineItem` `{scoreMaximum, label, resourceId: aid, tag: "aita"}`, so the LMS creates the grade column.

**AGS.**

- Line items are stored per LMS context in `assignments/{aid}.lti_lineitems[context_key]` and survive re-uploads.
- The URL is learnt from a deep-linked activity's launch, whose AGS claim names its `lineitem`.
- Failing that, release looks up `resourceId = aid` in the context's container and creates a line item if none exists. Creating one needs the `lineitem` scope.
- `POST …/grades/release` posts a score for each changed submission to `{lineitem}/scores`:
  - a released grade becomes `scoreGiven`/`scoreMaximum` with `FullyGraded`;
  - a withdrawn release sends no `scoreGiven` with `PendingManual`, which clears the LMS grade.
- The LMS user is the member's `lti_sub`. Members the LMS has never seen are reported as `skipped`.
- Each submission records `lms_sync {status, at, error, score}`.
- An LMS failure never undoes the release. `POST …/grades/lms-sync` (instructor) resends released grades that were not acknowledged, or every graded submission with `all=true`.

**NRPS.**

- `POST /v2/courses/{ch}/lti/roster-sync` (instructor) reads every linked context's membership container and follows `Link: rel="next"` (at most `lti.nrps_max_pages` pages).
- Each member goes through the same identity and role rules as a launch.
- Members that are not Active, or have no course role, are ignored.
- Removals happen only when the course is `lti_managed` and every context was read without error. Then LMS-sourced members that are no longer listed are marked `removed` (`removed_by: lms`). Members added in AI-TA are never touched.
- There is no schedule yet: instructors trigger the sync (a Cloud Scheduler job can call it later).

**Status.** `GET /v2/courses/{ch}/lti?check=true` (instructor) lists linked LMS courses. With `check=true` it also gets a token, reads the first roster page and lists the grade columns for each one. `scripts/v2_lti_check.py` wraps it.

Manual end-to-end test against Moodle in Docker: [MOODLE_DEV.md](MOODLE_DEV.md).

## 8. Notebook clients

All clients are thin views over the same server-side **threads** (§9). A student can move between Colab and JupyterLab and still see their conversation.

### 8.1 JupyterLab: `jupyterlab-aita` side panel (primary)

A JupyterLab 4 front-end extension (TypeScript, prebuilt and installed with `pip install jupyterlab-aita`). It works the same on a laptop and on JupyterHub.

```
┌──────────────────────────────┬─────────────────────────────┐
│ lab2.ipynb                   │ AI-TA · CP260 · Lab 2       │
│                              │ [Q3 ▾]  [General]           │
│ **Q3 (4)** Segment the floor │ ─────────────────────────── │
│ ##Ans                        │ you: why is my mask empty?  │
│ ▶ code cell (active)         │ tutor: check the z-axis…    │
│   output …                   │ you: …                      │
│                              │ tutor: ▌ (streaming)        │
│                              │ ─────────────────────────── │
│                              │ [ Ask about Q3…        ] ⏎  │
│                              │ [Submit lab]   ⚙ signed in  │
└──────────────────────────────┴─────────────────────────────┘
```

- **Context awareness.** It uses `INotebookTracker` to follow the active notebook and cell. The active cell is mapped to a question with the `aita_format` rules (nbgrader `grade_id`, Otter question, legacy `**Qn**` region), and that question's thread is selected automatically; the student can switch threads.
- **Live content.** Each message sends the *live* notebook model (unsaved edits included, outputs trimmed), so no save is needed.
- **Streaming.** Replies stream token by token from `/v2/threads/{id}/messages` (NDJSON). Markdown and LaTeX render with JupyterLab's own renderers.
- **Panel actions:** sign in (device flow, with the token kept by the extension), submit, view grade and feedback, request a regrade. Instructors also get "upload as assignment" and "check rubric" (instructor agent).
- **Future hook (§14):** it can insert generated practice cells below the current question (`NotebookActions`), with instructor-approved content only.

The server URL and course id come from notebook metadata (`metadata.aita = {server, course, assignment}`), written when the instructor publishes the assignment. They can also come from JupyterHub/site configuration, so students never edit settings.

**As built (phase 7, step 2).** `packages/jupyterlab-aita` is one pip package with two parts:
- **The panel** (TypeScript, prebuilt labextension) sits in the right sidebar and follows `INotebookTracker`. For a stamped notebook it maps the active cell to its question from the cell stamps, in the browser; an unstamped cell belongs to the item above it, and the preamble and epilogue go to *General*. Each message and each submission sends the live notebook model (`model.toJSON()`), unsaved edits included. Replies render with JupyterLab's markdown renderer as untrusted content (sanitized, LaTeX typeset), and a streamed reply re-renders about every 120 ms.
- **A Jupyter server extension** (`jupyterlab_aita`, routes under `<base_url>/aita/`, behind the Jupyter login) makes every AI-TA call through `aita.Session`. The browser therefore never calls the AI-TA server: the server needs no CORS, and JupyterLab shares the token cache, the incremental workspace sync and the output trimming with the Colab panel. The extension also maps nbgrader, Otter and v1 notebooks to questions with the `aita_format` readers (`POST /aita/items`, by cell position, because JupyterLab invents cell ids for older notebooks).

The target is resolved in this order: the notebook's `metadata.aita`, then the panel settings (`jupyterlab-aita:plugin`, which a hub sets in `overrides.json`), then `AITA_SERVER` / `AITA_COURSE` / `AITA_ASSIGNMENT`. Under each released question the panel shows earlier regrade requests and their answers, and *ask for a regrade* while one is allowed (extension route `/aita/regrade`; §9.6).

**As built (phase 7, step 3): author mode, for instructors.**
- **When it applies.** The panel switches to author mode for a notebook that names no assignment: no `metadata.aita` stamp, and no target from the settings or the environment. Typically this is the instructor's own source notebook.
  - **Server.** It finds the server in the notebook's `metadata.aita_author` link, the settings, `AITA_SERVER`, or the last server signed in to (`aita.auth.cached_servers`). Otherwise it asks for the address.
  - **Sign-in.** Sign-in needs only the server (`/aita/signin` with `server`).
  - **Courses.** The course list comes from `/v2/me`: only the courses where the user is an active instructor.
  - **Not an instructor.** Someone who teaches no course gets a message telling students to open the notebook downloaded from their course page.
  - **Preview notebooks.** A student preview (`metadata.aita.preview`) only gets a note saying what it is.
- **Assignment.** The view offers:
  - *Check:* how AI-TA reads the notebook (format, questions, points, rubric parts, warnings), and whether the id already exists, in which case an upload replaces it.
  - *Preview as student:* the released notebook, built exactly as an upload would build it, saved as `<name>-student-preview.ipynb` next to the source and opened.
  - *Upload*, after a confirmation: course, id (from the file name), title, kind, open and due dates, and publish. The dates are a PATCH after the upload.

  After an upload the notebook gets `metadata.aita_author = {server, course_handle, assignment_id}`, so the next upload needs no choices. The server strips that key from the released notebook and from previews.
- **Assistant.**
  - **Draft after this cell:** an instruction, plus the notebook outline with the selected cell marked, goes to the `instructor` model chain. The model returns cells as JSON (`cell_type`, `source`, and `nbgrader` fields when the notebook uses nbgrader), written in the notebook's own format; the system prompt carries a guide per format. The server inserts the draft into a copy of the notebook and parses it, and reports the new questions, warnings, or a parse error. The panel shows the cells rendered and inserts them only on *Insert*. If the notebook changed length meanwhile, they go after the active cell instead.
  - **Check rubric:** the selected cell's question, or every question when the cell is outside one. The model reviews ambiguities, the model answer, rubric gaps (alternative and partial answers, components an AI grader can't apply) and marks. The server's own findings come first, such as AI-TA-format marks written outside the bold (`**Q2** (3)` counts as 10 marks; it must be `**Q2 (3)**`).
  - **Billing:** both tasks are billed to the course as `purpose: authoring`, `role: instructor`.
- **Server routes.** `POST /v2/courses/{ch}/authoring/check|preview|assist` (`src/v2/routes_authoring.py`) are for instructors and store nothing; uploading stays `POST …/assignments`. Through the extension, the panel uses `/aita/author/status` and `/aita/author` (actions check, preview, upload and assist).

### 8.2 Colab: chat widget in `aita-client` (preserved)

Colab doesn't allow third-party UI extensions, so the closest equivalent is **one widget cell** near the top of the notebook (anywidget, which renders in Colab):

```python
import aita
aita.panel()   # reads server/course from notebook metadata or arguments; device-flow sign-in on first use
```

It shows a question selector, a scrollable multi-turn conversation and an input box, plus Submit. It replaces v1's chat cell, button cell and reply output for every question. It reads the notebook with `google.colab._message.blocking_request('get_ipynb')`, which works with unsaved content, and trims outputs before sending. Replies come in streaming.

A per-question compatibility shim (`ta.show_teaching_assist_button(...)`) is kept, so v1 notebooks run unchanged while instructors migrate.

**As built (phase 7, step 1).** `packages/aita-client` (import name `aita`):
- `auth`: the device flow and LMS connect keys, with a per-server token cache in `~/.config/aita/credentials.json` (mode 0600).
- `api.Client`: the v2 endpoints, plus streamed replies.
- `env`: notebook access. Colab uses `get_ipynb`. Jupyter and VS Code use the saved file, with a reminder to save when it is older than the last cell run.
- `workspace`: incremental sync, using the server's content hash and size cuts.
- `session.Session`: UI-independent actions.
- `widget.Panel`: the anywidget panel.
- `compat`: the v1 shim. One panel per notebook, and later question buttons switch it to their question.

Server additions made for the client:
- The stamped notebook's `metadata.aita` names the `server`.
- A message that carries a workspace sync returns `workspace_rev` in its `start` event, so the next sync builds on it.

Since phase 8b the panel also lists regrade requests under each released question and offers *ask for a regrade* (`Session.request_regrade`, `Client.request_regrade`; §9.6).

The panel follows the notebook's theme (JupyterLab and VS Code CSS variables). It renders markdown with raw HTML shown as text, and with only http(s) and mailto links. Network calls run on a worker thread; the notebook is read on the kernel's main thread, because Colab answers `get_ipynb` only there.

### 8.3 Plain Jupyter / VS Code (fallback until a VS Code panel exists)

`aita-client` also runs in classic Notebook 7 and VS Code notebooks. It locates the notebook file through `__session__` / `JPY_SESSION_NAME` (Jupyter) or `__vsc_ipynb_file__` (VS Code), reads the saved file, and prompts the student to save if the file is older than their last cell run. It uses the same widget as Colab. A VS Code side-panel extension is a later phase; it reuses the server thread API unchanged.

### 8.4 Optional: Jupyter AI persona

For sites that already run Jupyter AI 3.x, `jupyter-ai-aita` registers an `AitaPersona(BasePersona)` (entry point `jupyter_ai.personas`). It relays the message plus attached cells to the thread API and streams the reply. It lacks active-cell awareness, so it is secondary to 8.1.

### 8.5 MCP server: bring your own agent

For students (and instructors) who work with Claude Code, Codex, Gemini CLI or another MCP-capable agent, AI-TA is also exposed as a **remote MCP server** at `/v2/mcp` (Streamable HTTP transport, OAuth bearer token = the same device-flow JWT). The course's rules still apply because every tool goes through the same services and authorization as the other clients:

| Tool | Who | Behaviour |
|---|---|---|
| `list_assignments`, `get_assignment(id)` | student | Questions, points, objectives; no solutions or rubrics |
| `get_course_material(query)` | student | RAG excerpts from course materials |
| `ask_tutor(assignment, question, message, notebook?)` | student | Same thread and turn pipeline as the panel (logged, rate-limited, hint-only policy), so the agent gets the tutor's hint, never the rubric |
| `submit(assignment, notebook)` / `get_feedback(assignment)` | student | Submission and released grades and feedback |
| `get_class_insights(assignment)` | instructor | Aggregates from the interaction log (common misconceptions, stuck questions) |

Instructors decide per assignment whether MCP access is allowed (`assignments/{aid}.allow_agents`). Turns made through MCP are tagged `client: mcp` in the interaction log, so instructors can see how agent-assisted work happened. The server is a thin adapter over the thread and assignment services (official `mcp` Python SDK, mounted in the FastAPI app). It adds no new business logic.

### 8.6 Releases and client versions (phase 8f, as built)

**Packages.** `aita-format`, `aita-client` and `jupyterlab-aita` go to PyPI together, all at the same version. Each one pins the one it builds on with `==`: `jupyterlab-aita` pins `aita-client`, which pins `aita-format`. `jupyterlab-aita` is a prebuilt extension: the wheel holds the compiled panel and the server-extension config, so `pip install jupyterlab-aita` needs no Node. It requires `jupyterlab>=4,<5`.

**Making a release.** `scripts/release_clients.py bump X.Y.Z` writes the version into every place it appears: the pyprojects, the `__version__`s, the pins and `package.json`. Pushing the tag `clients-vX.Y.Z` starts `.github/workflows/release-clients.yml`, which runs these steps:
1. Checks that every version matches the tag.
2. Builds the sdists and wheels and runs `twine check`.
3. Installs `jupyterlab-aita` into a clean virtualenv from those files only, and checks that both extensions are enabled.
4. Runs the Galata tests against that install.
5. Publishes with PyPI trusted publishing (OIDC, no stored token).

A manual run builds and tests without publishing, or publishes to TestPyPI. The operator's steps are in DEPLOYMENT.md, "Releasing the notebook clients".

**Version check.**
- **The header.** Every request from `aita-client` carries `X-AITA-Client: aita-client/0.1.0` (`aita/version.py`); the device-flow and token calls carry it too. `jupyterlab-aita` adds itself, giving `aita-client/0.1.0 jupyterlab-aita/0.1.0`.
- **The check.** The `/v2` router checks the header (`src/v2/client_version.py`) against `clients.min_versions` in platform-config.yaml. A listed package below its minimum gets **426** with `{error: client_too_old, package, have, need, message}`. The message carries the fix, for example "pip install -U jupyterlab-aita, then restart JupyterLab" or "%pip install -U aita-client, then restart the session" in Colab. The panels show it like any other error, so an outdated install fails at sign-in with that sentence.
- **What passes.** Requests without the header (console, LTI, scripts) and packages the server doesn't know are not checked.
- **`GET /v2/version`** returns `{api, min_clients}`.
- **When to raise a minimum.** Raise it only for a server change that breaks older clients, and only after the fixed clients are on PyPI. Additive server changes (new routes or fields) need no minimum change.
- **The other direction.** A client newer than the server is not checked. Releasing clients only after the server they need is deployed keeps that safe.

## 9. Conversations, tutoring and grading flow

### 9.1 Threads

A conversation is a first-class server resource, not tied to any client:

```
threads/{thread_id}            course_handle, org_id, assignment_id, question_id | null (general), student,
                               created_at, last_turn_at, turn_count, last_snapshot
threads/{thread_id}/turns/{n}  role (student|tutor), text, created_at, client,
                               snapshot {answer_text, outputs_text, outputs_error, has_image,
                                         notebook_sha256, answer_sha256, found} (student turns),
                               model, usage, assessment | assessment_error (tutor turns; hidden from students)
```

There is one thread per (student, assignment, question), plus one general thread per assignment. The thread id is a hash of those four values, so opening a thread is idempotent. v1 shared a single ADK session per notebook across all questions. The LLM context for a turn is the question's own history (the last 20 turns, capped at 40k characters), plus the current snapshot, plus the rubric and RAG material. Instructors and TAs can read their students' threads; students only their own. Only the owner can post.

v2 calls the model directly through `model_registry` (`v2/llm.py`), not through ADK runners. History lives in the thread store, replies stream as real token deltas, and every call returns token usage for the ledger. The course's student prompt (default or per-course override) is still the system instruction, extended with v2 rules (keep the rubric confidential, treat student text as data).

API:

| Endpoint | Who |
|---|---|
| `POST /v2/courses/{ch}/assignments/{aid}/threads` `{question_id}` | active member; returns the thread with its turns |
| `GET /v2/courses/{ch}/assignments/{aid}/threads[?student=]` | students: own; staff: all |
| `GET /v2/threads/{tid}` | owner or course staff (staff also see assessments) |
| `POST /v2/threads/{tid}/messages` `{message, notebook?, client}` | owner; NDJSON stream |
| `GET /v2/courses/{ch}/assignments/{aid}/next` | `next_activity` policy hook (returns null in v2.0) |

### 9.2 One tutor turn

```mermaid
sequenceDiagram
  participant S as Student client
  participant API as /v2/threads/{id}/messages
  participant F as aita_format
  participant R as RAG
  participant A as Agent (model_registry)
  participant L as interaction log
  S->>API: message, live notebook JSON (trimmed)
  API->>API: authz (active student), rate limit, quota
  API->>F: extract_responses(notebook, stored assignment) → snapshot for this question
  API->>R: retrieve(course, question + message)
  API->>A: history + prompt(context, question, rubric*, snapshot, message)
  A-->>API: streamed reply (+ hidden JSON assessment, usage)
  API-->>S: NDJSON: delta … delta, done | error(public message)
  API->>L: append student turn + tutor turn (snapshot, model, usage, assessment)
```
`*` The rubric always comes from the instructor's stored assignment, never from the student notebook.

Stream protocol (`application/x-ndjson`): `start {thread_id, turn}`, then `heartbeat` (every 15 s while waiting) and `delta {text}`, ending in `done {turn, model, notice?}` or `error {detail}`. Refusals happen before the stream starts, with real status codes: 403 (not an active member), 404 (unpublished assignment, someone else's thread), 409 (a reply is already being generated in this thread), 422 (unreadable notebook), 429 (per-student rate limit), 503 (tutor switched off), 402 (org quota exhausted). Staff are exempt from the last three. When a turn fails, nothing is stored except a `tutor_error` interaction event. After `done`, the hidden assessment runs (utility role, structured output); then the tutor turn is updated and one `tutor_turn` interaction event is written. This step is shielded from client disconnects. Courses can switch it off with `assessment_enabled: false`.

### 9.3 Submissions and grading

- `POST /v2/courses/{ch}/assignments/{aid}/submissions` `{notebook}`: the server extracts the student's answer to every question with `extract_responses` and stores it at `courses/{ch}/assignments/{aid}/submissions/{email}`, with the attempt number, answered and blank questions, and the notebook hash. Closed assignments refuse student submissions.
- `POST .../grade` `{students?, regrade}` (TA+): grades each submission in an independent task and streams NDJSON progress, as v1 `/grade_notebook` does. Each question uses the existing q&a scoring prompt (`SCORING_QA_PROMPT` or the course override) with v1's prompt layout and "total marks" parsing. Calls go through the v2 LLM seam ("scoring" role), so they fail over and are metered. Marks are clamped to the question's points. Blank answers score 0 without a model call. Per-question failures are recorded with a public message.
- Results go to the submission's `grade`, are mirrored to v1's `Students/{email}/Notebooks/{aid}` marks document (without creating an implicit v1 membership), and are logged as a `grade` interaction event.
- `POST .../grades/release` (instructor): students see their grade and feedback only after release (`GET .../submissions/me`). Release stores a copy of the grade that students and the LMS read; staff changes after it wait for the next release (§9.6). Phase 6 also pushes released grades to AGS: `scoreGiven`, `scoreMaximum`, `activityProgress: Completed`, and `gradingProgress: PendingManual` until release, then `FullyGraded`.

- **Staff tests** (added after the staging dry run, 2026-12-12). TAs and instructors may submit, for example to try a lab from the panel. Such a submission is a *staff test*: it carries `staff_test: true`, and older ones are recognised by the submitter's course role. It can be graded and marked, and the submitter sees its grade at once in `submissions/me` (with no regrade requests). It is never released, accepted in bulk, sent to the LMS (`ags.publish_grades` skips it whichever route calls it) or counted with the students'. The submissions listing flags it (`staff_test`), and the console lists it after the students with a *Staff test* badge. The assignment response carries `your_role`; when that is staff, both panels show a warning under the title (`aita.schedule.staff_note`), the JupyterLab submit dialog repeats it, and the submit notice says so.

### 9.4 Assignment kinds and dates (phase 8d, as built)

`src/v2/schedule.py` holds the rules; the fields live on the assignment document and survive a re-upload.

- **Kind** (`kind`): `lab` (the default, and what older assignments are), `quiz` or `practice`. The kind sets the default of the **tutor switch** (`tutor`: off for a quiz, on otherwise). The instructor can override it per assignment, and changing the kind resets it. The course switch (`isactive_tutor`) still turns the tutor off everywhere. With the tutor off, a student's message gets 403 ("The tutor is off for this quiz"); staff can still try the tutor. The switch only stops AI-TA's tutor, so a quiz that must be done without any AI needs invigilation. **Practice** is not graded: grading and release answer 409, and deep linking offers no grade column.
- **Dates** (`open_at`, `due_at`, aware datetimes; a time without a zone is refused). Before `open_at`, students still see the assignment in the list (with `is_open: false`), but the questions, the notebook, threads, tutor messages, workspace sync and submission all answer 403 "This assignment opens on …". Staff are never held to the dates.
- **Late policy** (`late_policy = {mode, penalty_percent_per_day, cutoff_days}`): `accept` records the submission as late; `refuse` answers 403 after the due date; `penalty` takes the given percentage per started day off the grade at grading time (`grade.raw_total`, `grade.late_penalty_percent`), and after `cutoff_days` it refuses. A submission carries `late = {late_by_s, penalty_percent, due_at}` or null.
- **Extensions** (`extensions = {email: due_at}`, `PUT|DELETE …/assignments/{aid}/extensions/{email}`, instructors): the student's own due date, from which the late rule counts. Students see their own (`my_due_at`), never others'.
- **LMS:** the line item carries `startDateTime` and `endDateTime`. A new grade column is created with them; changing a date PUTs every known line item (GET first, since AGS replaces the whole line item), and the PATCH response reports the outcome per LMS context. Deep-linked activities carry `available.startDateTime` and `submission.endDateTime`.
- **Panels:** both panels show a one-line summary under the title (`aita.schedule.note`, in the kernel's time zone), for example "Quiz: the tutor is off. Due 20 Jan 2027, 23:59 IST. Late work is not accepted." Refusals reach them as the server's 403 message.
- Assignment documents are cached in each process for `cache.ttl_s.assignment` (30 s), so a changed tutor switch reaches other instances within that time; the date checks use the current time and need no cache refresh.

### 9.5 Projects (as built)

A **project** is a fourth kind of assignment, for open-ended work with no notebook and no rubric. `src/v2/project.py` holds the logic, and `src/v2/routes_projects.py` the endpoints.

- **Creating one:** `PUT …/assignments/{aid}/project` (instructor) takes `{title, brief, parts, publish}`. Each part is `{id, title, points, guidance}`; the console starts with *Code and results* and *Write-up*. The stored `assignment` has `format: "project"`, the brief as its preamble, and one question per part. That way the total points, the LMS grade column, release, extensions and the late rule all work as for notebooks. Saving again replaces the brief and parts and keeps the dates, extensions, submissions and LMS column. A project id can't be reused for a notebook upload, nor the other way round, and a PATCH can't change a project's kind. There is no notebook: `…/notebook` answers 404, and notebook submission and rubric grading answer 409.
- **Submitting:** `POST …/project-submissions` (multipart) takes:
  - `writeup`, a PDF of at most 20 MB, checked by its `%PDF-` header. It is stored as a course blob of kind `document`, private to the student and staff. Leaving it out keeps the previous attempt's write-up.
  - `repo_url`, a GitHub link, `git@` address or `owner/name`.
  - an optional `ref` (branch, tag or commit).
  - `outputs_dir`, a directory in the repository.

  The server resolves the ref to a commit through the GitHub API and checks that the outputs directory exists at that commit. Mistakes answer 422 with what to fix. The submission records `project = {repo: {url, owner, name, ref, commit, outputs_dir, files, outputs}, writeup: {sha256, name, size}}`, so later pushes don't change what is marked. The open date, closing and the late rule apply as for notebooks. The PDF is served at `GET …/submissions/{student|me}/writeup`, by a redirect to a signed URL.
- **Private repositories:** the server reads GitHub with the token in `AITA_GITHUB_TOKEN`, if one is set. This should be a fine-grained token on the course's organisation with read-only *Contents* and *Metadata*, kept in Secret Manager (setup: docs/DEPLOYMENT.md, "GitHub access for projects"). Without a token, only public repositories can be submitted. Because the token can read every repository in the organisation, a student could submit a classmate's repository. The staff submissions list therefore shows each submission's repository and flags any repository that more than one student submitted.
- **AI review drafts, never marks:** `POST …/reviews` (TA or instructor, NDJSON progress like grading) drafts comments for each submission that has no current review. With `regrade`, it redrafts them all.
  - **What the model gets:** the brief, the parts and their guidance, and the PDF as a file part. From the repository at the pinned commit: the file list, the markdown and code within a budget (README first; notebooks as cell sources plus short text outputs; virtual environments and build folders skipped), the outputs directory's text files, and up to 8 of its images.
  - **What it returns:** JSON with `overall`, per-part `comments` addressed to the student, and `staff_notes` (claims to verify, results the code doesn't seem to produce, signs of copying). The prompt forbids marks.
  - **Where it is kept:** the draft is stored as `submission.review` with its attempt and commit. Students never see it. A new attempt keeps the old draft, marked as for an older attempt.
  - **Billing:** the call is billed as `purpose: grading`, `role: scoring`.
- **Marks:** `PUT …/submissions/{student}/marks` (TA or instructor) takes marks and feedback for every part. Each part's marks must be at most its points. The late penalty applies as in §9.4. The grade has the same shape as a notebook grade, with parts as questions, and it is mirrored to v1. Changing marks unreleases the grade until the instructor releases again, which also updates the LMS.
- **Tutor:** on by default. For a project, the system prompt says the work is open-ended: help with planning, methods, errors and judging results, but don't write the student's code or write-up and don't predict marks. A thread may be about the whole project or one part. In the console, students ask from the project page, and every student conversation page now has a message box. The panels show "Project: hand in the write-up and repository on the AI-TA web page."

### 9.6 Grade review and regrades (phase 8b, as built)

`src/v2/grade_review.py` holds the rules, `src/v2/routes_submissions.py` the staff endpoints and `src/v2/routes_regrades.py` the requests.

- **The AI grade stays beside a change.** `PUT …/submissions/{student}/grade/questions/{qid}` `{marks, feedback?, reason?}` (TA or instructor) sets one question's marks and feedback. The AI's own result moves to `questions[qid].ai`, and `questions[qid].override = {by, at, source, reason}`. `DELETE` on the same path brings the AI result back. Marks above the question's points answer 422. Totals and the late penalty are recomputed, and the v1 marks mirror follows.
- **Reruns keep staff changes.** `POST …/grade` takes `questions` (regrade only those answers; implies `regrade`) and `replace_overrides`. A rerun updates `ai` under a staff change and leaves the change in place, unless `replace_overrides`, which is audited as `ai_replaced`. Questions a partial run didn't grade keep their entries. A new attempt is graded whole, and staff changes for the old answers are dropped. The console offers *Regrade all*, *Regrade with the AI* for one student, and *Regrade this answer*.
- **Accept AI grades in bulk:** `POST …/grades/accept {students?}` marks graded submissions as reviewed (`grade.reviewed = {by, at}`). Grades with grading errors are left out and listed. Each submission's review state is `ai`, `reviewed` or `changed`.
- **Audit trail:** every change appends `{at, by, question_id, old {marks, feedback}, new, source, reason}` to the submission's `grade_audit` subcollection and logs a `grade_change` event. Sources: `staff`, `regrade_request`, `undo`, `ai_replaced`. Project marks (`PUT …/marks`) audit the parts they change. The staff submission view returns the trail as `audit`.
- **Release copies the grade.** Students, the panels and the LMS read `grade.published`, a copy taken at release. Later changes (by hand, by a rerun of the grader or by an accepted regrade) don't reach them until the instructor releases again. Such a grade shows as *changed since release*. Release now covers those grades too: it refreshes the copy and sends the new score to the LMS. Withdrawal clears the copy. Grades released before 8b have no copy and show their live state until the next change. This replaces the earlier rules that a rerun or new project marks withdrew a released grade.
- **Regrade requests (students).** `POST …/assignments/{aid}/regrade-requests` `{question_id, reason}` is allowed only on a released grade and only for students. The reason must be at least 10 characters. A student gets `regrade_requests_per_question` requests per question: a course setting (0–5, where 0 turns requests off), defaulting to `grading.regrade_requests_per_question` (1). A student can't ask again while a request on that question is waiting. The request id is a hash of (assignment, student, question, n), created atomically, so a double click can't make two. `GET …/submissions/me` adds `regrade_requests` (status, note, marks before and after) and `regrade_limit` once a grade is shown.
- **The queue (staff).** `GET /v2/courses/{ch}/regrade-requests?status=open|accepted|declined|all&assignment_id=` lists requests. `POST /v2/courses/{ch}/regrade-requests/{rid}` `{decision: accept|decline, marks?, feedback?, note, release?}` answers one: TA or instructor; `release` is for instructors only. Accepting changes the question like a staff change, with source `regrade_request` and the request id in the audit. The student sees the decision and note at once. The new marks reach the student and the LMS at the next release, or at once with `release: true`. A request can be answered only once.
- **Console:**
  - The course has a *Regrades* tab, with the waiting requests (or all of them) linking to the submission.
  - The submissions table shows the review state, *changed since release* and waiting requests. It also has *Accept N AI grades* and a *Release grades* count that includes changed grades.
  - The submission page shows, per question, the AI's result beside a change, *Change the marks*, *Back to the AI grade*, *Regrade this answer* and the requests on that question with accept or decline forms. It also has the history table.
  - Students get *Ask for a regrade* under each released question or project part, with the answers to earlier requests.
  - Settings has *Regrade requests per question*.
- **Panels:** both panels list requests under each released question and offer *ask for a regrade*, through `Session.request_regrade` in `aita-client` and `/aita/regrade` in `jupyterlab-aita`.

## 10. Usage, quotas and payments

- **Usage ledger:** every v2 LLM call (tutor, assessment, grading) appends `{ts, org_id, course_handle, user, purpose, role, model, input_tokens, output_tokens, cached_tokens, thoughts_tokens, total_tokens}` to `usage_events` (with `expire_at` for a 400-day TTL). It also increments `usage_daily/{org}_{yyyymmdd}` and `usage_monthly/{org}_{yyyymm}`, each broken down `by_course` and `by_purpose`. `total_tokens` includes thinking tokens, which are billed as output. Courses without an org are accounted under `_unassigned`. Reports: `GET /v2/orgs/{org}/usage?month=` (org admin), `GET /v2/platform/usage?month=` (platform admin).
- **Quotas:** a per-org monthly token budget (`orgs/{org}.quota.monthly_tokens`, set with `PATCH /v2/platform/orgs/{org}`), falling back to `platform/config.default_quota`, plus the existing per-student rate limit. The check is one read of the monthly rollup. Staff see a notice in `done` from 80%. At 100%, students get HTTP 402 ("course AI budget used up") and staff still get service.
- **Payments (later phase):** Stripe Billing with metered usage. Org records gain `stripe_customer_id`, and a nightly job pushes `usage_daily` to Stripe meters. Until then, the platform admin reads usage reports at `/v2/platform/usage`.

## 11. Firestore collections (new in v2)

```
platform/config                         runtime overrides of config/platform-config.yaml: model_registry, default_quota, media_limits (§15.4)
users/{email}                           name, platform_roles[], created_at, last_login
orgs/{org_id}                           name, status(pending|active|suspended), plan, quota, stripe_customer_id
orgs/{org_id}/members/{email}           role(org_admin|instructor), status
courses/{ch}                            (+ org_id, open_enrollment, lti_managed, media_limits override set by the platform operator)
courses/{ch}/workspaces/{aid}_{email}   cell manifest {cell_id: sha256}, rev, updated_at (§15.2)
courses/{ch}/workspaces/{..}/cells/{sha256}   small cell text (larger content goes to blobs)
blobs/{sha256}                          course, kind, mime, size, status (pending|ready|rejected), derivatives, created_by (§15.3)
courses/{ch}/members/{email}            role, status, source, lti_sub, lti_issuer, removed_by
courses/{ch}/assignments/{aid}          format, assignment (normalized JSON), source_notebook (gs://), lti_lineitems {context_key: url}
lti_registrations/{reg_id}              issuer, client_id, auth_login_url, auth_token_url, jwks_url, deployment_ids[], org_id, email_domains[], status
lti_contexts/{hash}                     issuer, deployment_id, context_id, course_handle, reg_id, nrps_url, ags_lineitems_url, ags_scopes
lti_users/{hash}                        issuer, sub, email, lms_email, synthetic, name
lti_states/{state}                      nonce, issuer, reg_id, target_link_uri, expires_at   (Firestore TTL)
lti_nonces/{hash}                       expires_at   (single-use launch nonces; Firestore TTL)
device_codes/{device_code}              user_code, status, email, expires_at (TTL)
threads/{tid}, threads/{tid}/turns/{n} see §9.1
courses/{ch}/assignments/{aid}/submissions/{email}   responses, attempt, status, grade {total, max, questions, released, published, reviewed}, lms_sync; projects: project {repo, writeup}, review (§9.5)
courses/{ch}/assignments/{aid}/submissions/{email}/grade_audit/{auto}   at, by, question_id, old, new, source, reason (§9.6)
courses/{ch}/regrade_requests/{rid}     assignment_id, student, question_id, n, reason, status (open|accepted|declined), marks_before/after, note, decided_by/at (§9.6)
interaction_events/{auto}               append-only log: tutor_turn, tutor_error, submission, grade, grade_release, grade_change, grades_accepted, regrade_request, regrade_decision (§14; exported to BigQuery later)
usage_events/{auto}                     see §10 (TTL 400 days via expire_at)
usage_daily/{org}_{yyyymmdd}            rolled-up counters (by_course, by_purpose)
usage_monthly/{org}_{yyyymm}            same, read by the quota check
```
v1 collections (`courses/{ch}/Notebooks`, `Students`, `pdf_submissions`) are untouched. v2 assignment endpoints write `assignments/{aid}` and also mirror q&a rubrics into `Notebooks/{aid}`, so v1 grading keeps working on them.

## 12. Security notes

- LTI: verify the signature against the platform JWKS (cached, with refresh on unknown `kid`); check `iss`, `aud` and `azp`, single-use nonces and `exp`/`iat` skew ≤ 5 min, and that the deployment id is registered. The tool private key lives in Secret Manager, with rotation through multiple `kid`s in JWKS.
- Device flow: user codes are 8 characters from an unambiguous alphabet, expire after 10 minutes, and polling is rate limited. Approval requires an authenticated session plus explicit confirmation, to prevent session-fixation phishing.
- Web console (phase 8): the `/v2` API accepts the session cookie as well as bearer tokens, so cookie-authenticated writes (`POST`, `PUT`, `PATCH`, `DELETE`) must carry a console header and an `Origin` that matches the service. Bearer-token calls from notebook clients are unaffected.
- Students never receive rubric text. Errors returned to clients go through `public_error_message`.
- Instructor-supplied prompts and notebook content are treated as data inside clearly delimited sections. The tutor prompt tells the model to ignore instructions embedded in student answers.

## 13. Alternatives considered

- **Build on PrairieLearn:** strong on hosted grading and LTI, but it has its own question format and hosting, no in-notebook tutor, and no Colab support. Adopting it means rewriting assignments and dropping the tutoring and Colab goals. We use it as a design reference instead (for example, its AI-grading credit model).
- **nbgrader as the grading engine:** we read its format but don't run its pipeline. nbgrader needs a shared filesystem (or JupyterHub) and executes code, while our grading is rubric-based through an LLM. A later phase could add autograding with tests in a sandbox (Cloud Run jobs).
- **PyLTI1p3:** dormant and Django/Flask-only (see §7).
- **Rely on general coding agents (Claude Code, Codex) instead of a tutor:** they optimise for completing the task, which works against learning, and they know nothing of the course's rubric, materials or policies. They also give instructors no visibility and plug into no grading. AI-TA offers MCP (§8.5) so students who prefer such agents still go through the course's tutor policy and logging.
- **VS Code only, with a coding-agent-style panel:** VS Code gives the best panel UX, but it would drop Colab (free, zero-install, what students use today) and institution-hosted JupyterHub. The side panel is built for JupyterLab first. VS Code follows as another thin client of the same thread API.
- **JupyterHub `ltiauthenticator`:** handles login only, with no AGS or NRPS. It's still useful for institutions that put JupyterHub behind their LMS; AI-TA's LTI tool can be added alongside it.

## 14. Adaptivity (future), and the hooks v2.0 puts in place

Goal: adapt hints, practice items and content to each student, based on their interactions. Not built in v2.0. The table lists what v2.0 does now so that adaptivity needs no redesign later.

| Hook (built in v2.0) | Why adaptivity needs it |
|---|---|
| **Interaction log** (`interaction_events`): every student turn, with a snapshot of the answer at that moment, plus every tutor turn, submission, grade and regrade, keyed by course/assignment/question/student | The training and analysis signal; shows how a student's work evolved, not just the final answer |
| **Hidden per-turn assessment:** besides its visible reply, the tutor returns `{correctness: 0–1, objectives: [...], misconceptions: [...], hint_level: 0–3, off_topic: bool}` (structured output, never shown to the student) | Cheap labels produced at interaction time; without them, mastery would have to be inferred later by re-reading transcripts |
| **Learning objectives** on questions (`Question.objectives`), from nbgrader/Otter custom metadata or set on the dashboard, plus a per-course objective list | The axis along which mastery is measured and content is chosen |
| **Item abstraction:** a question may later carry a `generator` (instructor prompt + constraints) instead of a fixed prompt; generated variants go to `courses/{ch}/item_bank/{id}` with `status: proposed / approved` | Lets the instructor agent author variants that instructors approve before students see them |
| **Policy interface** `next_activity(student, course, assignment) -> Activity / None` (returns None in v2.0) | One place to plug in a rule-based or LLM policy later |
| **Client delivery points:** the JupyterLab panel can insert approved cells below the current question; the Colab widget can show an item inline | Generated content reaches students without new client releases |

Later phases add a **student model**: mastery per objective per student, updated from assessments and grades (e.g. Bayesian knowledge tracing or an Elo-style update). They also add the policy itself, instructor controls (on/off per assignment, limits, item approval), and analytics dashboards. Adaptive items are **practice only** by default; graded work stays the same for everyone unless the instructor opts in.

Privacy: the interaction log is personal data. It needs a retention period per org (TTL), access limited to the student and the course staff, export/delete on request, and exclusion from model training by providers (the Vertex AI default).

## 15. Workspace sync, media and caching

### 15.1 Where the cost is

In the Phase 4 protocol, a client sends the whole (trimmed) notebook with every tutor message; the server then extracts the one answer it needs. The prompt sent to the model is already small, because only the active question, its rubric, the student's answer and the thread history go in. The waste is upload bandwidth and per-turn parsing. Two other gaps:
- Instructor images are discarded at upload, so the tutor never sees them.
- The tutor cannot see the student's earlier parts (for example part (a) while helping with part (b)) without the client resending them.

### 15.2 Items, stamped notebooks and incremental workspace sync

**Items.** At publish, the server segments the instructor notebook (`aita_format.segment`).
- Every cell gets an **item id** and a **role**:
  - a question's cells belong to the item named by the question id;
  - material before the first question belongs to `_preamble`;
  - roles are `instruction`, `context`, `prompt`, `answer`, `test` and `marker`.
- Items are the unit everything else refers to: snapshots, grading, the interaction log, metrics, and the nodes of the content graph (§16).
- An instructor can name items explicitly with cell metadata `aita.item_id`. That is how instruction-only nodes get stable ids.

**Stamped student notebook.** `GET /v2/courses/{ch}/assignments/{aid}/notebook` returns the student version of the notebook, built by the server:
- solutions are blanked;
- tests and format markers are removed;
- instructor outputs are kept on instruction cells;
- each cell is stamped with `metadata.aita = {item_id, role, cell_id}` and a stable nbformat cell `id`;
- non-answer cells are marked `editable: false, deletable: false`.

Answers in a stamped notebook are found by their stamps, not by text alignment, so a student who edits a prompt, reorders cells or adds scratch cells is still read correctly. Cells a student adds carry no stamp; clients attribute them to the item of the nearest stamped cell above. Notebooks distributed by other means (nbgrader, Otter, a v1 Colab link) fall back to format markers and alignment.

**Workspace.** The server keeps a **workspace** per (student, assignment):
- a revision number, and the ordered list of the student's cells, each `{cell_id, item_id, role, sha256}`;
- the content of answer and scratch cells, keyed by hash: source, cell type, and text outputs. Images arrive with step 3 as blob references.
- the items delivered to the student (the whole notebook for a static assignment; the visited nodes in §16).

Clients send only cells whose hash differs from the last revision the server acknowledged:

```json
{"base_rev": 41,
 "cells": [{"cell_id": "c17", "item_id": "q3b", "role": "answer", "cell_type": "code",
            "source": "…", "outputs_text": "…", "outputs_error": "",
            "results": {"pose_error_m": 0.04, "reached_goal": true}}],
 "removed": ["c19"],
 "order": ["c1", "c2", "…", "c17", "c18"]}
```

- **Content hash:** `sha256(source "\0" outputs_text "\0" outputs_error ["\0" canonical_json(results)] ["\0" "blobs:" sha,sha,…])`, with the results and blobs parts present only when non-empty (`aita_format.content_sha`; canonical JSON has sorted keys, compact separators and UTF-8). The server computes it after applying size limits, and the manifest's hashes for released cells use the same function, so a client compares a cell against the manifest to decide whether to send it. Contents are stored once per hash, so re-sending identical content is free. Clients in other languages must reproduce the canonical JSON exactly (number formatting in particular); a mismatch only costs a redundant upload.
- **Structured results:** `results` is a JSON object of instructor-defined outputs, such as device state from a phone, Raspberry Pi, Arduino or Jetson, or metrics from a simulator (Isaac Sim, a simulated 5G network). The instructor's library displays it with the output type `application/vnd.aita.result+json` (`aita_format.RESULT_MIME`); clients and `aita_format` lift it out of the cell's outputs, merging several in order (later keys win). It is stored as canonical JSON (Firestore cannot hold nested arrays), limited by `storage.workspace_result_bytes`, and shown to the tutor and the grader as `{The cell results are}`. Results alone count as an answer. Large data (frames, point clouds, video) goes to the blob store (§15.3) and the results hold a reference.
- **Ordering:** `order` (optional) lists every workspace cell id exactly once, in notebook order; anything else is a 422. Without it, existing cells keep their order and new cells are appended.
- **Cells without a stamp:** a sent cell with no `item_id` keeps its previous attribution, or becomes `role: "scratch"` and belongs to the nearest stamped answer cell above it.
- **Placeholders:** an answer cell still holding its released placeholder counts as blank.
- **Revisions:** a sync that changes nothing does not bump `rev`.
- **Mismatch:** if `base_rev` does not match, the server answers 409 with the current revision, and the client sends a full snapshot (`"full": true`).
- **Piggybacking:** a tutor message can carry the same `workspace` object, so one request per turn both syncs and asks.

**Tutor context from the workspace.**
- The answer to the thread's item is all its answer and scratch cells, in order.
- The prompt's volatile tail also includes the student's answers to the preceding items, truncated (`tutor.prior_items` and `tutor.prior_item_chars` in platform-config.yaml). This lets the tutor see part (a) while helping with part (b).

**Submissions** can be made from the workspace (`{"from_workspace": true}`), with no notebook upload. The Phase 4 `notebook` fields stay as a fallback for simple clients.

### 15.3 Content-addressed blob store

- **Storage:** Cloud Storage, at `gs://{bucket}/{org}/{course}/blobs/{sha256}`. Metadata lives in `courses/{ch}/blobs/{sha256}`: kind, content type, name, size, status (`pending`, `uploaded`, later `ready`), uploaders, whether it is public instructor media, and header info such as a point cloud's point count.
- **Upload flow:**
  1. The client hashes each file and calls `POST /v2/courses/{ch}/blobs:check {files: [{sha256, size, content_type, name}]}`.
  2. For each file the server answers `present` (already stored: nothing to upload), `rejected` (type, size or course storage, with the reason) or `upload`. An `upload` answer carries a signed PUT URL to a staging path `_pending/{org}/{course}/{sha256}/{upload_id}`.
  3. The client uploads directly to Cloud Storage, which avoids Cloud Run's 32 MiB request limit, then calls `POST …/blobs/{sha256}/complete {upload_id}`.
  4. The server checks the actual size, the type's magic bytes, the LiDAR point count from the header, and the SHA-256 of the bytes, then copies the file into place. Without that hash check, anyone could store garbage under the hash of a file someone else will upload later.
  - Abandoned staging uploads are removed by a bucket lifecycle rule. Re-uploading identical content costs nothing, and stored bytes count toward the course's storage limit (`courses/{ch}.storage_bytes`).
- **Visibility:** a student can read blobs they uploaded or proved they hold (by checking the hash), plus instructor media; staff can read every blob of the course. `GET …/blobs/{sha256}` returns a short-lived signed download URL.
- **References:** notebook outputs and attachments refer to blobs with the output type `application/vnd.aita.blob+json` (`{sha256, mime, size}`); workspace cells list them in `blobs`, which is part of the content hash. A tutor message can carry `attachments` (up to `max_attachments_per_message`).
- **Model input:** blobs go to the model as `gs://` file parts that Vertex reads directly (checked live), so their bytes never pass through the API server.
  - Images are sent as they are: a message's attachments, and the latest output image of the answer in the workspace.
  - Every kind goes through `v2.processor.model_parts`, which also writes the line the prompt uses to name each attachment (`{The student attached} video lab.mp4 (10 min; the first 120 s are shown)`). Media that failed processing is named with the reason and not shown.
- **Durations at upload:** `/complete` reads audio and video durations from the container header (`v2.avinfo`: MP4/QuickTime/M4A, WebM, WAV, FLAC, MP3, Ogg) through a few ranged reads, so no ffmpeg is needed and a 100 MB video costs a few small requests. Video longer than `max_seconds` is accepted, and the model sees only its first `max_seconds`. Audio longer than `max_seconds` is refused, because clipping it would mean re-encoding. A WebM recorded live in the browser usually has no duration in its header; it is clipped the same way.
- **Processing (`v2.processor`):** runs in the `/complete` request, at publish for instructor images, and on demand (`POST …/blobs/{sha256}/process`, staff). It is a plain function, so a Cloud Run job or queue worker can run it later. Results go to `{org}/{course}/derived/{sha256}/…`, and the blob is marked `ready`. A failure marks it `failed` with the reason; the blob stays stored and the prompt says it could not be processed. Measured: a 2M-point cloud takes about 1 s to convert and render, plus up to about 2.5 s to decompress a `binary_compressed` PCD.
  - Images: resized to `model_max_px` on the longest side when larger; GIF is converted to PNG, because Gemini does not read GIF. Smaller images in a readable type are sent as they are.
  - Video: nothing to compute. The model reads the original with `video_metadata` (`fps` = `model_fps`; `end_offset` clips to `max_seconds`) at `model_resolution` (default low), all set per course in `media_limits`. Measured live on 2026-12-06: 8 s at 1 fps and low resolution cost 519 input tokens, prompt included, and the model saw only the clipped part.
  - Audio: nothing to compute.
  - LiDAR: see below.
- **LiDAR:**
  - **Canonical storage format:** binary little-endian **PLY**. It has arbitrary per-point properties (`x y z` float32, plus optional `intensity`, `ring`, `t`, `red green blue`), simple dependency-free readers and writers, and wide tool support (Open3D, CloudCompare, PCL).
  - **Adapters (`v2.pointcloud`):** PLY (ascii and binary, either endianness), **PCD** (ascii, binary, and binary_compressed, with an LZF decoder) and **LAS/LAZ** (laspy with the lazrs backend) convert on upload to `derived/{sha256}/canonical.ply`. Field names are normalised (`gps_time` and `timestamp` become `t`; packed PCD `rgb` becomes `red green blue`; 16-bit LAS colour is reduced to 8 bits).
  - **Georeference:** LAS coordinates are stored relative to the LAS offset, recorded as `comment aita offset x y z` in the PLY header and in blob metadata, so float32 keeps millimetre precision. Scale, version and CRS (when pyproj can parse it) go into metadata. The original file is kept.
  - **Model view:** the model cannot read point clouds, so the processor renders PNG views and writes a text summary.
    - Views: a top-down (BEV) image coloured by height and a front view (x-z density). Scans centred on a sensor at the origin also get a range image (azimuth × elevation, coloured by nearness); other clouds get a side view.
    - Summary: point count, fields, bounds and extent, offset, density, range from the sensor, intensity statistics, classes and CRS.
    - The model receives the summary and the views; clients can download the views and the canonical PLY from `GET …/blobs/{sha256}`.
- **Instructor media:** at publish, images in the instructor notebook become public blobs of the course: output images, markdown attachments, and `data:` URIs in markdown, which are turned into attachments first. The release records them per item (`media`). `GET …/notebook` puts the bytes back for plain Jupyter and Colab; `?inline=false` returns references for clients that fetch and cache blobs themselves. The question's figures are sent in the stable prompt prefix (§15.5), so with an explicit cache they are paid for once per question, not once per student turn. Student turns carry only student cells.
- **Privacy:** signed URLs expire in minutes (`blobs` in platform-config.yaml), and blob access is scoped to the course. A Cloud Storage lifecycle rule enforces a retention period per org (student video may show faces). Stored bytes count toward the org's quota.

### 15.4 Platform parameters and media limits

All platform-operator parameters live in [`config/platform-config.yaml`](../../config/platform-config.yaml). It covers model chains and retries, token and device-code lifetimes, tutor history and prompt-size limits, timeouts, storage limits, cache TTLs, usage and quota defaults, and media limits. The file is read through `src/platform_config.py`, which validates every key and rejects unknown ones. Layers, later winning:
1. The shipped file.
2. An operator file named by `AITA_PLATFORM_CONFIG`, deep-merged.
3. Firestore `platform/config` runtime overrides, for `model_registry`, `default_quota` and `media_limits` only.
4. Per-course overrides set by the platform operator (`courses/{ch}.media_limits`, via `PUT /v2/courses/{ch}/media-limits`, platform admin only). `GET …/media-limits` shows any member the effective limits and the storage used.

Instructors cannot raise their own limits. Default media limits:

| Kind | Accepted types | Max size | Other limits |
|---|---|---|---|
| image | png, jpeg, webp, gif | 10 MB | resized to ≤ 2048 px for the model |
| video | mp4, webm, mov | 100 MB | ≤ 120 s; sampled at 1 fps for the model |
| audio | wav, mp3, m4a, ogg, flac | 25 MB | ≤ 10 min |
| lidar | ply (canonical), pcd, las, laz | 50 MB | ≤ 2 M points; rendered views for the model |
| per message | — | — | ≤ 4 attachments |
| per course | — | 5 GB stored | — |

### 15.5 Prompt layout for model-side caching

Gemini discounts repeated prompt prefixes automatically (implicit caching). The tutor prompt is therefore ordered from most to least stable:
1. **System instruction:** the course prompt and v2 rules, then the **question block**: context, question, rubric, rubric output and course material.
   - Course material is retrieved once per question, not per message or per student, and kept in `courses/{ch}/assignments/{aid}/question_context/{qid}`. It is refreshed daily, or at once when the question changes (the record keeps the retrieval query's hash).
2. **Prefix:** the question's instructor figures, as a fixed opening exchange (`{The question's figures are}` with the images, then a short model acknowledgement). The release records which figures belong to which question.
3. The thread **history**.
4. The **volatile tail:** the student's current answer, code output, attachments and message.

Parts 1 and 2 are identical for every student on a question. Cached tokens are recorded in the usage ledger (`cached_tokens`).

**Implicit caching, measured on Vertex (global endpoint, 2026-12-06):**
- **Implicit caching is opportunistic.**
  - Unary calls on gemini-3.5-flash and 3.5-flash-lite sometimes reported 4k–12k cached tokens for a shared 10–16k-token prefix, in blocks of about 4k. Repeating the same experiment minutes later gave no hits.
  - gemini-3-flash-preview never reported hits.
  - **Streaming calls never reported cached tokens.**
  - Prefixes of 6–7k tokens with a varying tail never hit.
- **Consequence:** the stable layout is necessary but does not guarantee savings for streamed tutor turns, so v2 creates explicit caches.

**Explicit context caches (`v2.llm_cache`, step 5):**
- **What is cached:** the system instruction and prefix for one question on one model, as a Vertex *cached content*. Turns then send only history and tail, plus the cache's name. The key is a hash of (model, system, prefix), so an edited question, rubric, course prompt, course material or figure is a new cache, never a stale one.
- **When a cache is made** (`context_cache` in platform-config.yaml): the prefix is estimated at `min_tokens` or more (default 4096), and the same prefix was requested `create_after_requests` times within `ttl_s` (default 2 in 30 min, counted per instance). Storage is billed per token-hour, so idle questions do not get caches.
- **Lifetime:** `ttl_s`, extended whenever a turn finds less than half of it left. An idle question's cache expires on its own.
- **Sharing:** a registry (`llm_caches/{key}`) lets every Cloud Run instance use the same cache. A failed create (a model without caching, a prefix below the model's minimum) is recorded and not retried for `retry_uncacheable_s`.
- **Fallback:** a cache belongs to one model. When the chain falls back to another model, that model gets the full request (`model_registry` builds each candidate's request separately). If a cache has expired or been deleted under a turn, the turn is sent again uncached and the registry entry dropped.
- **Billing:** creating a cache bills its tokens once as input, recorded as a `context_cache` usage event. Cached tokens on later turns appear as `cached_tokens`. Storage hours are not in the ledger yet.
- **Measured live (gemini-3.5-flash, 2026-12-06, `scripts/v2_cache_smoke.py`):** student A's first turn was uncached and their second created the cache. Student B's first turn was then a hit: 5,887 of 5,912 input tokens came from the cache, on a streamed call, where implicit caching had never hit. The size estimate (characters / 4) overstated that prefix about 1.9x, because the repetitive test text tokenises compactly; it errs toward trying, and a create below the model's minimum is simply recorded as uncacheable.

### 15.6 Server-side request costs

Per message, the server does:
- one thread read;
- a parallel batch of: course, assignment, membership and quota reads;
- a bounded read of the last 20 turns (not the whole thread).

Course, org and platform settings and the parsed assignment are cached in process for 30–60 seconds (keyed by assignment version), and invalidated by writes in the same process. Membership and quota counters are always read fresh, so removals and budgets take effect immediately.

## 16. Adaptive delivery: a content graph (design; built after the JupyterLab panel)

Goal: the instructor designs the content once, as a **graph of items**, and the server decides which item each student sees next, based on that student's responses as analysed by the tutor. Only what gets *served* is adapted; the content itself is authored and approved in advance. A linear notebook is the special case of a graph that is a single chain, and is how every existing assignment is represented.

### 16.1 Content model

- **Nodes are items (§15.2):** an ordered group of cells with an `item_id`, a kind and metadata.
  - **Kinds:** `instruction` (explanation, demo code), `question` (prompt, answer region, rubric, points, objectives), `practice` (ungraded question), `checkpoint` (a short question used for routing).
  - Items are authored in a notebook like today, one item per question plus `aita.item_id` metadata for instruction items. Variants of an item (§14 item bank) are alternative nodes, approved by the instructor.
- **Edges are directed**, listed per node in order:

  ```yaml
  # notebook metadata aita.graph, or a sidecar graph.yaml uploaded with the notebook
  entry: intro
  nodes:
    intro:  {next: [{to: q1}]}
    q1:     {next: [{to: q2, when: "correctness >= 0.8"},
                    {to: q1_remedial, when: "turns >= 6 or 'sign error' in misconceptions"},
                    {to: q1_hint, choose: tutor, why: "student is partly right but stuck on the method"},
                    {to: q2}]}               # default
    q1_remedial: {next: [{to: q1}], max_visits: 2}
  ```

- **Guards (`when`)** are a small, safe expression language, not code. They are evaluated over the student's metrics for the current item (§16.3), such as `correctness`, `turns`, `attempts`, `time_s`, `hint_level_max`, `misconceptions` and `objectives`, and over per-objective mastery once that exists.
- **Edges marked `choose: tutor`** form a candidate set. When several are eligible, the tutor (utility role, structured output) picks one, given the item's history, the instructor's `why` texts and the assessments. It can only choose among edges the instructor defined, never invent content. It records a short rationale.
- **Edge order:**
  1. The first matching guarded edge wins.
  2. Otherwise the tutor chooses among the `choose: tutor` edges.
  3. Otherwise the unguarded default edge applies.
- **Validation at publish:**
  - every edge target exists;
  - every node is reachable from `entry`;
  - every node has a default edge or is terminal;
  - cycles have `max_visits`;
  - graded items reachable on some paths but not others are flagged to the instructor (fairness).
- **Versioning:** a student's path pins the assignment version it started on.

### 16.2 Delivery

- **Path:** each student has a path in the workspace: a list of visits `{item_id, version, delivered_at, left_at, edge, chooser: guard|tutor|default, rationale}`.
- **Advancing:** `POST /v2/courses/{ch}/assignments/{aid}/advance` (the student finished or wants to move on, typically after a check of their answer) evaluates the current node's edges and returns the next item's cells. The same `cells` event can appear in a tutor stream when the tutor's answer concludes the item: `{"type": "cells", "op": "insert", "after": "<cell id>", "item_id": "q1_remedial", "cells": [...]}`.
- **Delivered cells** are stamped exactly like the static notebook (§15.2), so sync, snapshots and grading work unchanged.
- **Clients:**
  - **JupyterLab:** inserts real cells.
  - **VS Code:** the same, later.
  - **Colab:** has no cell-insertion API. Served items are shown and answered inside the chat widget, and answers are stored in the workspace.
  - **Static mode:** clients that request the whole notebook keep getting it.
- **Safety:** only instructor-approved items are served as executable cells. Anything the tutor writes live remains Markdown in the panel.

### 16.3 Raw metrics (always preserved)

Raw metrics are computed per student and per item visit from the interaction log, which stays the source of truth, and materialised in `courses/{ch}/assignments/{aid}/progress/{email}`:
- **Time:** delivery to leaving the item, plus active time from client focus and edit heartbeats, with idle gaps capped.
- **Interaction:** number of tutor turns and of answer revisions (distinct snapshot hashes); highest hint level received; misconceptions seen; whether the answer changed after a hint.
- **Correctness:** correctness of the final answer (rubric grade when graded; otherwise the last hidden assessment); correctness trajectory across turns.
- **Coverage:** the set and sequence of items covered, revisits, and the edges taken with their chooser and rationale.

Metrics are never overwritten by scoring. They can be exported (BigQuery, §14) and recomputed from the log if their definitions change.

### 16.4 Pluggable scoring models

Turning raw metrics into a score is a separate, replaceable module:

```python
class ScoringModel(Protocol):
    name: str
    def score(self, graph, path, metrics, grades, params) -> Score: ...
        # Score: raw, max, normalized, components[{name, value, weight}], explanation
```

- **Selection:** the instructor selects a model and its parameters per assignment (`scoring: {model: rubric_sum, params: {...}}`).
- **Built-in models:**
  - `rubric_sum`: today's behaviour, normalised over the graded items actually served;
  - `mastery`: weighted per-objective correctness;
  - `completion`;
  - `weighted`: a linear combination of named metrics with instructor weights and caps.
- **Where models come from:** installed by the platform as Python entry points (`aita.scoring_models`); instructors choose and configure, they never upload code.
- **Recomputation:** scores are derived data, recomputed whenever the model or its parameters change. The released, normalised score is what goes to the LMS (AGS).

### 16.5 Connected devices and simulators

Cells can drive a connected device (a phone, Raspberry Pi, Arduino or Jetson) or a simulator, possibly in the cloud (Isaac Sim, a simulated 5G network), through instructor-provided libraries.
- **Execution stays on the student's side.** The kernel on the student's machine talks to the device or simulator; the platform never executes cells or brokers device traffic.
- **Only results enter the platform.** The instructor's library decides what to report and emits it as structured results (§15.2), so device state and metrics reach the tutor, the grader, guards (§16.1) and raw metrics (§16.3) as named fields rather than scraped text. Items can declare the fields they expect in `metadata.aita.results` (names, units, ranges) so the tutor sees them labelled and guards can refer to them.
- **Trust.** Results computed on the student's machine can be fabricated. That does not matter for tutoring, but it does when results count toward a grade:
  - A cloud simulator can sign its results with a key the platform issues per (student, assignment), or report them to the platform directly. The platform then marks those results as verified.
  - Physical devices generally cannot prove their results. Instructors should treat them as self-reported, for example by grading the code and explanation and using device results as supporting evidence.
- **Access to cloud simulators.** If a simulator needs per-student credentials, quotas or session limits, the platform is the natural broker, since it knows who is enrolled: it can issue short-lived per-student tokens that the instructor's library presents to the simulator.
- **Privacy.** Device outputs can be personal data (a phone's location, camera or microphone). Only what the instructor's library reports enters the platform and reaches the LLM. A per-course setting will let the instructor declare which personal data a course collects, and results fields can be marked as never sent to the model.
- **Runs.** Re-running a cell with identical output does not change its content, so the workspace never sees it. Clients report execution events (item, success or error, duration) separately when run counts matter for metrics.

### 16.6 What v2 builds now so this needs no redesign

- Item ids and roles, the stamped notebook, and item-keyed workspaces (step 2), including structured cell results (§16.5).
- The reserved `cells` stream event and the `path` field on workspaces.
- `next_activity()` (§14) becomes the graph policy entry point.
- Learning objectives and the hidden assessment supply the guard inputs.
- Grading already records per-item marks, and the interaction log keeps every turn with its snapshot.
