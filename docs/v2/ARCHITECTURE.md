# AI-TA v2 Architecture

Status: draft, 2026-12-05. Branch `v2`. Companion: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## 1. Goals

1. **Four user classes with clear boundaries.** Developer, platform operator, instructor (and TA), student.
2. **Any notebook client.** Google Colab, JupyterLab/Notebook 7 (local or JupyterHub), and VS Code all use one client library. JupyterLab additionally gets a chat panel through Jupyter AI.
3. **Open formats.** Read assignments written for nbgrader (cell metadata, schema v3) and Otter-Grader, as well as today's `**Q1**` / `##Ans` markers.
4. **LMS integration through LTI 1.3**, with Moodle first. The LMS owns course rosters, enrollment and the gradebook. AI-TA owns tutoring, rubrics and AI grading.
5. **Resilience to model churn.** This is already done in `model_registry.py`: roles map to fallback chains.
6. **Don't break v1.** Existing Colab notebooks and `/assist`, `/eval` and the other v1 endpoints keep working during the transition.

Non-goals for v2.0: running student code server-side (autograding with hidden tests), and our own payment UI. v2.0 records usage so billing can follow.

## 2. User classes and what each one controls

| Class | Identity | Where they work | Controls |
|---|---|---|---|
| **Developer** | GitHub | This repo, CI | Code, default prompts, `DEFAULT_CHAINS`, schema migrations. Has no runtime privileges. |
| **Platform operator** | `platform_admin` role | Cloud Run/GCP console, `/v2/platform/*` | Model registry, global limits, onboarding orgs, LTI registrations, plans/quotas, usage reports |
| **Org admin** (optional) | `org_admin` on an org | `/v2/orgs/{org}/*` | Approves instructors in their institution, sees org usage. Platform admins can do everything an org admin can. |
| **Instructor / TA** | `instructor` / `ta` membership on a course | Dashboard, notebook client, LMS | Course settings, enrollment approval (when not LTI-managed), assignments/rubrics, prompts, grading review, grade release |
| **Student** | `student` membership on a course | Notebook client, LMS | Ask the tutor, submit, view grades, request regrade |

Configuration is split three ways by owner:

- **Deployment config** (env vars, Secret Manager): GCP project, OAuth client, signing keys, LTI tool private key. Owned by the operator and changed by redeploying.
- **Platform runtime config** (Firestore `platform/config`): model registry, default quotas, feature flags. Owned by the operator and changed through the API.
- **Course config** (Firestore `courses/{ch}`): model preference, prompts, rate limits, tutor on/off. Owned by the instructor.

## 3. Component view

```mermaid
flowchart LR
  subgraph Clients
    C1[Colab notebook<br/>aita-client]
    C2[JupyterLab / Hub<br/>aita-client + Jupyter AI persona]
    C3[VS Code notebook<br/>aita-client]
    LMS[Moodle / Canvas<br/>LTI 1.3 platform]
    DASH[Instructor & platform<br/>dashboards]
  end
  subgraph "AI-TA server (Cloud Run)"
    V1[v1 routes<br/>api_server.py]
    V2[v2 routers<br/>src/v2/]
    LTI[LTI 1.3 tool<br/>src/v2/lti/]
    CORE[services: tutoring, grading,<br/>RAG, usage ledger]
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
│   ├── aita-client/          # environment-agnostic notebook client (Colab/Jupyter/VS Code)
│   └── jupyter-ai-aita/      # Jupyter AI persona that relays to /v2/tutor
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

**Library choice:** PyLTI1p3 hasn't had a release since 2022 and has no FastAPI adapter. We implement the protocol directly on PyJWT (already a dependency, and it has `PyJWKClient`) plus `cryptography`. That's roughly 400 lines with a mock-platform test suite.

From a launch, the student lands on a page with the notebook download/open link and a device code pre-approved for the client, so no second sign-in is needed.

## 8. Notebook clients

**`aita-client`** (pip package, a successor to `colab_grading_client`):

```python
import aita
ta = aita.connect("https://ai-ta…run.app", course="iisc/2026-jan/cp260")  # device-flow sign-in, token cached
ta.ask("Q3", "Why is my loss diverging?")    # or ta.ask_button("Q3")
ta.submit("lab2")
```

How it reads the current notebook:

| Environment | Method |
|---|---|
| Colab | `google.colab._message.blocking_request('get_ipynb')` (as today) |
| JupyterLab / Notebook 7 | Path from `ipykernel`'s `__session__` / `JPY_SESSION_NAME`, then read the saved `.ipynb`. The client asks the user to save first, or triggers a save through `ipylab` when installed. |
| VS Code | `__vsc_ipynb_file__` global, then the saved file |
| Fallback | explicit `ta.ask(..., notebook_path=...)` |

It trims outputs before upload (configurable size cap; images downscaled or dropped). Server errors are shown as clean messages, not raised as tracebacks.

**`jupyter-ai-aita`** is a Jupyter AI 3.x persona (entry point `jupyter_ai.personas`, class `AitaPersona(BasePersona)`). In `process_message`, it:
1. resolves the attached notebook or cells (`process_attachments`) or the most recently active notebook in the workspace;
2. calls `/v2/tutor/ask` with the same device-flow token stored by `aita-client`;
3. streams the reply with `stream_message`.

Requires JupyterLab ≥ 4.4 and jupyter-ai ≥ 3.1. Not available in Colab, where students use `aita-client` buttons.

## 9. Tutoring and grading flow (v2)

```mermaid
sequenceDiagram
  participant S as Student client
  participant API as /v2/tutor/ask
  participant F as aita_format
  participant R as RAG
  participant A as Agent (model_registry)
  participant U as usage ledger
  S->>API: notebook JSON, question_id, message
  API->>API: authz (active student), rate limit, quota
  API->>F: parse(notebook) → Question(id)
  API->>R: retrieve(course, question + message)
  API->>A: prompt(context, question, rubric*, answer, outputs, message)
  A-->>API: response (+ usage_metadata)
  API->>U: record(org, course, user, role, model, tokens)
  API-->>S: NDJSON stream: progress / heartbeat / response | error(public message)
```
`*` The rubric is drawn from the instructor's stored assignment, never from the student notebook.

Grading reuses `score_question` / `score_pdf_submission`. Results are written to the existing marks documents, then, if the assignment is LTI-linked, to AGS (`scoreGiven`, `scoreMaximum`, `activityProgress: Completed`, `gradingProgress: PendingManual` until the instructor releases, then `FullyGraded`).

## 10. Usage, quotas and payments

- **Usage ledger:** every LLM call appends `{ts, org, course, user, role, agent_type, model, input_tokens, output_tokens, cached_tokens}` to `usage_events`. Daily rollups go to `usage_daily/{org}_{yyyymmdd}`. Sources: ADK event `usage_metadata`, and `response.usage_metadata` for direct calls.
- **Quotas:** a per-org monthly token budget (`orgs/{org}.quota`) and the existing per-student rate limit. Behavior: soft-warn at 80%; at 100%, students get "course AI budget exhausted" and instructors still get service.
- **Payments (later phase):** Stripe Billing with metered usage. Org records gain `stripe_customer_id`, and a nightly job pushes `usage_daily` to Stripe meters. Until then, the platform admin reads usage reports at `/v2/platform/usage`.

## 11. Firestore collections (new in v2)

```
platform/config                         model_registry, default_quota, flags
users/{email}                           name, platform_roles[], created_at, last_login
orgs/{org_id}                           name, status(pending|active|suspended), plan, quota, stripe_customer_id
orgs/{org_id}/members/{email}           role(org_admin|instructor), status
courses/{ch}                            (+ org_id, open_enrollment, lti_managed)
courses/{ch}/members/{email}            role, status, source, lti_sub
courses/{ch}/assignments/{aid}          format, assignment (normalized JSON), source_notebook (gs://), lti_lineitem
lti_registrations/{reg_id}              issuer, client_id, auth_login_url, auth_token_url, jwks_url, deployment_ids[], org_id
lti_contexts/{hash}                     issuer, deployment_id, context_id, course_handle, nrps_url, ags_lineitems_url
lti_users/{hash}                        issuer, sub, email
lti_states/{state}                      nonce, issuer, expires_at        (Firestore TTL)
device_codes/{device_code}              user_code, status, email, expires_at (TTL)
usage_events/{auto}                     see §10 (TTL 400 days)
usage_daily/{org}_{yyyymmdd}            rolled-up counters
```
v1 collections (`courses/{ch}/Notebooks`, `Students`, `pdf_submissions`) are untouched. v2 assignment endpoints write `assignments/{aid}` and also mirror q&a rubrics into `Notebooks/{aid}`, so v1 grading keeps working on them.

## 12. Security notes

- LTI: verify the signature against the platform JWKS (cached, with refresh on unknown `kid`); check `iss`, `aud` and `azp`, single-use nonces and `exp`/`iat` skew ≤ 5 min, and that the deployment id is registered. The tool private key lives in Secret Manager, with rotation through multiple `kid`s in JWKS.
- Device flow: user codes are 8 characters from an unambiguous alphabet, expire after 10 minutes, and polling is rate limited. Approval requires an authenticated session plus explicit confirmation, to prevent session-fixation phishing.
- Students never receive rubric text. Errors returned to clients go through `public_error_message`.
- Instructor-supplied prompts and notebook content are treated as data inside clearly delimited sections. The tutor prompt tells the model to ignore instructions embedded in student answers.

## 13. Alternatives considered

- **Build on PrairieLearn:** strong on hosted grading and LTI, but it has its own question format and hosting, no in-notebook tutor, and no Colab support. Adopting it means rewriting assignments and dropping the tutoring and Colab goals. We use it as a design reference instead (for example, its AI-grading credit model).
- **nbgrader as the grading engine:** we read its format but don't run its pipeline. nbgrader needs a shared filesystem (or JupyterHub) and executes code, while our grading is rubric-based through an LLM. A later phase could add autograding with tests in a sandbox (Cloud Run jobs).
- **PyLTI1p3:** dormant and Django/Flask-only (see §7).
- **JupyterHub `ltiauthenticator`:** handles login only, with no AGS or NRPS. It's still useful for institutions that put JupyterHub behind their LMS; AI-TA's LTI tool can be added alongside it.
