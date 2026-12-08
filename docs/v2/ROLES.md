# Who does what in AI-TA

This document lists, for each of the four people who work with AI-TA, every action they take, how they take it today, and what is planned. It describes the v2 platform (branch `v2`, behind `ENABLE_V2=1`); where the older v1 service still covers a gap, that is said.

| Role | Who | Works in |
|---|---|---|
| **Platform developer** | Maintains the code | This repository, CI |
| **Platform deployer** | Runs an AI-TA installation for one or more institutions | Google Cloud, the `/v2/platform` and `/v2/orgs` APIs, the LMS admin pages |
| **Instructor** (and TA) | Teaches a course | Jupyter or Colab, the LMS, the `/v2/courses` API |
| **Student** | Takes a course | Colab, JupyterLab or Jupyter, the LMS |

ARCHITECTURE §2 splits the deployer into a *platform operator* (the whole installation) and an optional *org admin* (one institution). Here both are the deployer.

**Status labels** used below:

- **Done**: built and tested, with a way to do it that the person can use (a panel, an LMS page or a script).
- **API only**: built and tested, but today you call the HTTP API yourself (`curl` with a sign-in token). Phase 8 adds web pages.
- **v1 only**: available in the v1 instructor dashboard (`/admin`), not yet in v2.
- **Planned**: in the implementation plan, with its phase.
- **Proposed**: not in the plan yet; suggested here.

How to get a token for the API (all roles): the device sign-in in `docs/DEPLOYMENT.md` → *Staging service* → step 6, or `aita.login(server)` in Python.

---

## 1. Platform developer

| Action | Status | How |
|---|---|---|
| Change server code, prompts, model chains | Done | `src/v2`, `src/model_registry.py`; tests in `tests/v2` |
| Change the notebook formats reader | Done | `packages/aita-format` |
| Change the clients | Done | `packages/aita-client` (Colab, Jupyter, VS Code), `packages/jupyterlab-aita` (JupyterLab panel) |
| Run the tests | Done | `pytest tests/`, package tests, `jlpm test`, Galata (see each package README); CI runs all of them |
| Try the server against a real LMS | Done | `docs/v2/MOODLE_DEV.md` (Moodle in Docker, locally or through ngrok to staging) |
| Release the client packages to PyPI | Proposed | Today they are installed from the repository; students will need `pip install aita-client` / `jupyterlab-aita` |

The developer has no runtime privileges: deployment and data belong to the deployer.

---

## 2. Platform deployer

### 2.1 The installation

| Action | Status | How |
|---|---|---|
| Deploy and redeploy the service | Done | `docs/DEPLOYMENT.md` (production, and the *Staging service* section) |
| Secrets, signing keys, OAuth client | Done | Secret Manager and env vars; `docs/DEPLOYMENT.md` |
| Storage bucket, Firestore database, TTLs | Done | `docs/DEPLOYMENT.md` |
| Grant platform-admin rights to a person | API only | `POST /v2/platform/admins {email}` |
| Choose models and fail-over chains | v1 only | v1 `/update_global_config`; v2 reads the model registry from platform config |
| Set media size limits | API only | `PUT /v2/media-limits` (platform default) and per course |
| See usage across institutions | API only | `GET /v2/platform/usage` |

### 2.2 Institutions (orgs)

| Action | Status | How |
|---|---|---|
| An institution asks to join | API only | Anyone signed in: `POST /v2/orgs {org_id, name}`; the org starts *pending* |
| Approve, suspend, set plan and quota | API only | `PATCH /v2/platform/orgs/{org}` `{status, plan, quota}` |
| Approve instructors of an institution | API only | The instructor calls `POST /v2/orgs/{org}/join`; the org admin approves with `PUT /v2/orgs/{org}/members/{email}` |
| See an institution's usage | API only | `GET /v2/orgs/{org}/usage` |
| Billing | Planned (phase 9) | Stripe, metered from the usage ledger |

### 2.3 Connecting an LMS (Moodle today)

| Action | Status | How |
|---|---|---|
| Register AI-TA as an LTI 1.3 tool in the LMS | Done | `docs/v2/MOODLE_DEV.md` (tool settings table) |
| Register the LMS with AI-TA | API only | `POST /v2/platform/lti/registrations`; check with `scripts/v2_lti_check.py` |
| Allow LMS e-mails to be trusted for an institution's domains | API only | `email_domains` on the registration (ARCHITECTURE §7.1) |
| Canvas, Blackboard, D2L | Planned | Same LTI 1.3 code; needs a walk-through per LMS |

### 2.4 Courses and accounts

In v2 a course is created by an approved instructor or by the first LMS launch, not by the deployer. The deployer's part is to approve the institution and its instructors.

| Action | Status | How |
|---|---|---|
| Create a course | API only | Approved instructor: `POST /v2/orgs/{org}/courses {term_id, course_id, course_name, enrollment_mode}`. Or an instructor launches AI-TA from the LMS course and chooses *create* |
| Add instructors and TAs to a course | API only | `PUT /v2/courses/{ch}/members/{email} {role: instructor|ta}`; with an LMS, LMS roles map automatically |
| Create the course's Python environment | Proposed | See §5 |

---

## 3. Instructor (and TA)

TAs can see members, submissions and students' conversations, and can run the grader. Course settings, members, uploading and publishing assignments, grade release and the LMS syncs are the instructor's.

### 3.1 Course setup

| Action | Status | How |
|---|---|---|
| Course settings (name, topics, enrollment mode, tutor on/off) | API only | `PATCH /v2/courses/{ch}` |
| Course prompts (tutor, scoring) | v1 only | v1 `/update_course_prompt` |
| Course material for the tutor (PDFs, notes) | v1 only | v1 `/upload_course_materials`, `/build_course_index` |
| Enrol students: roster CSV, approve requests | API only | `POST /v2/courses/{ch}/members/import`, `PUT …/members/{email}` |
| Enrol students from the LMS | Done | Students are added on first launch; `POST /v2/courses/{ch}/lti/roster-sync` syncs the whole class list |
| Define the course's Python environment | Proposed | See §5 |

### 3.2 Writing assignments

An assignment is a Jupyter notebook in one of three formats: nbgrader, Otter-Grader, or AI-TA markers (`**Q1** (marks)` heading, `##Ans` answer cell). Write it in any Jupyter you like, with your solutions and rubric in it.

| Action | Status | How |
|---|---|---|
| Write a notebook in nbgrader, Otter or AI-TA format | Done | Any Jupyter or Colab; formats in ARCHITECTURE §6 |
| Upload it as an assignment (draft or published) | API only | `POST /v2/courses/{ch}/assignments {assignment_id, notebook, publish}`; the reply lists format warnings |
| Publish, close, rename | API only | `PATCH /v2/courses/{ch}/assignments/{aid} {status, title}` |
| Put it in the LMS course | Done | LMS *Add activity → AI-TA → Select content* (deep linking) |
| Images, video, audio, LiDAR in the notebook | Done | Kept with the assignment and given to the tutor (ARCHITECTURE §15) |
| Upload from JupyterLab ("upload as assignment") | Planned (phase 7) | Instructor mode of the JupyterLab panel |
| Draft questions and rubrics with AI-TA's help; "check my rubric" | Planned (phase 7c / 7) | Instructor agent in the panel and over MCP |
| Adaptive assignments (a graph of items) | Planned (phase 7d) | ARCHITECTURE §16 |
| Due dates and late policy | Proposed | Today only *closed* stops submissions |

### 3.3 During the assignment

| Action | Status | How |
|---|---|---|
| Read a student's conversations with the tutor | API only | `GET /v2/courses/{ch}/assignments/{aid}/threads?student=…`, then `GET /v2/threads/{id}` |
| Turn the tutor off for the course | API only | `PATCH /v2/courses/{ch} {isactive_tutor: false}` |
| Allow students' own AI agents (MCP) | API only, then Planned (phase 7c) | `allow_agents` on the assignment; the MCP server itself is phase 7c |
| Dashboards of progress and usage | Planned (phase 8) | |

### 3.4 Grading

| Action | Status | How |
|---|---|---|
| Grade all or some submissions with the AI grader | API only | `POST …/assignments/{aid}/grade {students?, regrade}` (streams progress) |
| Look at submissions and grades | API only | `GET …/submissions`, `GET …/submissions/{student}` |
| Change a mark or the feedback by hand ("accept" or override) | Proposed | v1 has per-answer regrade (`/regrade_answer`); v2 needs an override endpoint and page |
| Release grades to students (and withdraw them) | API only | `POST …/grades/release {release}` |
| Push grades to the LMS gradebook | Done | Automatic on release when the course is linked to an LMS; `POST …/grades/lms-sync` resends |
| Handle regrade requests | Proposed | Needs the student request below, a queue, and the override |

---

## 4. Student

| Action | Status | How |
|---|---|---|
| Join a course | Done | From the LMS (automatic), or `POST /v2/courses/{ch}/enroll` and wait for approval |
| Get the assignment notebook | Done | LMS activity link, or `GET …/assignments/{aid}/notebook` |
| Sign in from the notebook | Done | Sign-in link, or the *connect key* the LMS page shows |
| Ask the tutor, per question, with the notebook as it is | Done | Colab/Jupyter: `import aita; aita.panel()`. JupyterLab: the AI-TA side panel (follows the current question) |
| Keep one conversation across Colab and JupyterLab | Done | Conversations are stored on the server |
| Submit | Done | *Submit* in either panel |
| See grade and feedback after release | Done | In the panel; also in the LMS gradebook |
| Request a regrade | Planned (phase 7) | In the panels; needs the instructor side (§3.4) |
| Use their own AI agent with the tutor's rules | Planned (phase 7c) | MCP server, when the instructor allows it |
| v1 notebooks with `show_teaching_assist_button` | Done | `aita.compat` keeps them working |

---

## 5. Python environments (proposed)

**What happens today.** AI-TA does not manage Python environments. A notebook names its kernel in `metadata.kernelspec` (for example `cp220_2025`, shown as "CP220-2025 environment"). When the notebook opens, JupyterLab starts the kernel of that name. If the machine does not have it, JupyterLab asks the student to pick one. The kernel is registered on each machine, in a `kernel.json` under `~/.local/share/jupyter/kernels/<name>/` that points to a Python interpreter, usually a conda environment. A notebook released by AI-TA keeps the instructor's `metadata.kernelspec`, so students' notebooks ask for the instructor's kernel name. Colab ignores kernelspecs: it has one runtime, and notebooks install what they need with `%pip install`.

**Making a new course environment on your own machine:**

```bash
conda create -n cp260_2026 python=3.12
conda activate cp260_2026
pip install ipykernel numpy matplotlib ...        # or: conda env update -f environment.yml
python -m ipykernel install --user --name cp260_2026 --display-name "CP260-2026"
```

Then choose *Kernel → Change Kernel → CP260-2026* in each notebook and save it. Keep the package list in an `environment.yml` (or `requirements.txt`) so it can be rebuilt.

**Proposal.** The course owns its environment, and AI-TA delivers it:

1. The instructor attaches an environment file (`environment.yml` or `requirements.txt`, with a kernel name) to the course (`PATCH /v2/courses/{ch}`).
2. Released notebooks carry that kernel name in `metadata.kernelspec`, and a first setup cell for Colab (`%pip install -r <course requirements URL>`).
3. On JupyterHub, the deployer builds one image per course from the same file (repo2docker or a Dockerfile) and offers it as a hub profile.
4. Locally, `aita setup <course>` builds the conda environment and registers the kernel.

---

## 6. Gaps worth scheduling

In rough order of value to a course that starts soon:

1. **Pages instead of API calls** for the deployer and instructor (phase 8): orgs, courses, members, assignments, grading and release.
2. **Grade override and regrade requests** (§3.4, §4), not yet in the plan.
3. **Instructor mode in the JupyterLab panel**: upload as assignment, check rubric, AI help writing questions (phases 7 and 7c).
4. **Course environments** (§5).
5. **Course prompts and course material in v2** (today v1 only).
6. **Due dates and late policy.**
7. **Client packages on PyPI**, so students can `pip install` them.
