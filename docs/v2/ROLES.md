# Who does what in AI-TA

This document lists, for each of the five people who work with AI-TA, every action they take, how they take it today, and what is planned. It describes the v2 platform (branch `v2`, behind `ENABLE_V2=1`); where the older v1 service still covers a gap, that is said.

| Role | Who | Works in today | Works in (planned) |
|---|---|---|---|
| **Platform developer** | Maintains the code | This repository, CI | Same |
| **Platform deployer** | Runs an AI-TA installation and offers it as a service to institutions | Google Cloud, the `/v2/platform` API, the LMS admin pages | Web console, plus Google Cloud for deployment |
| **Org admin** | Represents one institution: approves its instructors and sets its policies | The `/v2/orgs` API | Web console |
| **Instructor** (and TA) | Teaches a course | Jupyter or Colab, the LMS, the `/v2/courses` API | Web console, the JupyterLab panel, the LMS |
| **Student** | Takes a course | Colab, JupyterLab or Jupyter, the LMS | Same, plus the web console for courses and grades |

In the code, the deployer is the `platform_admin` role, and the org admin is `org_admin` on an org (ARCHITECTURE §2, §5.2). A platform admin can also act as any org admin. One person can hold several roles, for example org admin and instructor.

**Status labels** used below:

- **Done**: built and tested, with a way to do it that the person can use (a panel, an LMS page or a script).
- **API only**: built and tested, but today you call the HTTP API yourself (`curl` with a sign-in token). The web console (phase 8) adds pages; the step is given in brackets.
- **v1 only**: available in the v1 instructor dashboard (`/admin`), not yet in v2.
- **Planned**: in the [implementation plan](IMPLEMENTATION_PLAN.md), with its phase.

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
| Release the client packages to PyPI | Done (8f); 0.1.0 published 2026-12-10 | A `clients-vX.Y.Z` tag builds, tests and publishes all three packages (DEPLOYMENT.md, "Releasing the notebook clients"). Old clients get a message telling them to upgrade |

The developer has no runtime privileges: deployment and data belong to the deployer.

---

## 2. Platform deployer

### 2.1 The installation

| Action | Status | How |
|---|---|---|
| Deploy and redeploy the service | Done | `docs/DEPLOYMENT.md` (production, and the *Staging service* section) |
| Secrets, signing keys, OAuth client | Done | Secret Manager and env vars; `docs/DEPLOYMENT.md` |
| Storage bucket, Firestore database, TTLs | Done | `docs/DEPLOYMENT.md` |
| Grant or remove platform-admin rights | Done | Console: *Platform → Admins* (`POST /v2/platform/admins`) |
| Choose models and fail-over chains | Done | Console: *Platform → Models*; each model is checked before saving, and every instance picks the change up without a restart (`PUT /v2/platform/models`) |
| Set media size limits and the default token quota | Done | Console: *Platform → Limits* (`PUT /v2/platform/media-limits`, `/default-quota`); a single course's limits: `PUT /v2/courses/{ch}/media-limits` (API only) |
| See usage across institutions | Done | Console: *Platform → Usage*, by month, against each quota |

### 2.2 Institutions (orgs)

| Action | Status | How |
|---|---|---|
| An institution asks to join | Done | Console: *Register your institution* (`/console/orgs/new`), linked from the home page. The org starts *pending* and the requester becomes its org admin |
| Approve, suspend, set plan and quota | Done | Console: *Platform → Institutions*; requests waiting for approval are listed first |
| Billing | Planned (9) | Stripe, metered from the usage ledger |

### 2.3 Connecting an LMS (Moodle today)

| Action | Status | How |
|---|---|---|
| Register AI-TA as an LTI 1.3 tool in the LMS | Done | `docs/v2/MOODLE_DEV.md` (tool settings table) |
| Register the LMS with AI-TA | Done | Console: *Platform → LMS connections* shows the settings to enter in the LMS, registers it (Moodle URLs filled in from the issuer), checks its keys, and disables it |
| Allow LMS e-mails to be trusted for an institution's domains | Done | *Trusted e-mail domains* on the LMS connection (ARCHITECTURE §7.1) |
| Canvas, Blackboard, D2L | Planned | Same LTI 1.3 code; needs a walk-through per LMS |

---

## 3. Org admin

| Action | Status | How |
|---|---|---|
| Invite instructors | Done | Console: *Institution → Instructors* shows a join link (`/console/orgs/{org}/join`). Instructors open it, sign in and ask to join; someone declined earlier may ask again |
| Approve, decline or remove instructors; add one directly | Done | Console: *Institution → Instructors*. People outside the institution's e-mail domains are marked |
| Make another person an org admin, or back to instructor | Done | Same page. Nobody can change their own role |
| See the institution's courses | Done | Console: *Institution → Courses* (instructor, enrolment mode, tutor on or off) |
| See the institution's usage and quota | Done | Console: *Institution → Usage*, by month, by course and by use, against the monthly quota |
| Set institution policies: default course settings, media limits, students' own agents, the institution's e-mail domains | Done | Console: *Institution → Policies*, stored on the org (`policies`). New courses take the defaults; instructors can change them per course. Media limits can only be lower than the platform's, and courses get the lower of the two. If students' own agents are off, no assignment can allow them |
| Restrict the models an institution's courses may use | Planned | Needs per-institution model chains; until then every course uses the platform's chains |

Courses are created by approved instructors, or by the first launch from the LMS. The org admin controls who may create them.

---

## 4. Instructor (and TA)

TAs can see members, submissions and students' conversations, and can run the grader. Course settings, members, uploading and publishing assignments, grade release and the LMS syncs are the instructor's.

### 4.1 Course setup

| Action | Status | How |
|---|---|---|
| Create a course | Done | Console: *New course* on the home page (approved instructors). Or launch AI-TA from the LMS course and choose *create* |
| Course settings (name, topics, who can join, tutor on/off, progress notes) | Done | Console: *Course → Settings* |
| Course page: description, links and announcements (markdown) | Done | Console: *Course → Settings* for the description and links; announcements on *Overview*. Every member sees them |
| Add instructors and TAs | Done | Console: *Course → Members* (add someone, or make a student a TA); with an LMS, LMS roles map automatically |
| Course prompts (tutor, scoring) | v1 only, then Planned (8c) | v1 `/update_course_prompt` |
| Course material for the tutor (PDFs, notes) | v1 only, then Planned (8c) | v1 `/upload_course_materials`, `/build_course_index` |
| Enrol students: roster CSV, approve requests | Done | Console: *Course → Members* (approve one or all, import a roster, remove) |
| Share a join link for the course | Done | Console: *Course → Members*. Following the link creates an enrolment request (or enrols directly in open mode). It can be turned off or replaced; once a course has one, joining needs it |
| Enrol students from the LMS | Done | Students are added on first launch; `POST /v2/courses/{ch}/lti/roster-sync` syncs the whole class list |
| Define the course's Python environment | Done (8e, 2026-12-10) | Console: *Course → Settings → Python environment*. See §6 |

### 4.2 Writing assignments

An assignment is a Jupyter notebook in one of three formats: nbgrader, Otter-Grader, or AI-TA markers (a `**Q1 (marks)**` heading, with the marks inside the bold, and an `##Ans` answer cell). Write it in any Jupyter you like, with your solutions and rubric in it.

| Action | Status | How |
|---|---|---|
| Write a notebook in nbgrader, Otter or AI-TA format | Done | Any Jupyter or Colab; formats in ARCHITECTURE §6 |
| Upload it as an assignment (draft or published) | Done | Console: *Course → Assignments → Upload a notebook*; the format warnings are shown |
| Publish, close | Done | Console: *Course → Assignments*. Rename: `PATCH /v2/courses/{ch}/assignments/{aid} {title}`, or upload again with a title |
| Preview the questions; download the students' notebook | Done | Console: *Assignment → Questions* (solutions and rubrics folded away) |
| Put it in the LMS course | Done | LMS *Add activity → AI-TA → Select content* (deep linking) |
| Images, video, audio, LiDAR in the notebook | Done | Kept with the assignment and given to the tutor (ARCHITECTURE §15) |
| Upload from JupyterLab ("upload as assignment"), preview as a student | Done (7, step 3) | Author mode of the JupyterLab panel, for a notebook that is not an AI-TA download |
| Draft questions and rubrics with AI-TA's help; "check my rubric" | Done in JupyterLab (7, step 3) | Drafts are inserted only when accepted; billed as `purpose: authoring`. Colab (`aita-client`) and MCP (7c) later |
| Mark an assignment as a lab (tutor on), a quiz (tutor off) or practice (not graded); turn the tutor on or off per assignment | Done (8d) | Console: *Kind* at upload, and the assignment's *Settings* tab; `PATCH …/assignments/{aid}` |
| Adaptive assignments (a graph of items) | Planned (7d) | ARCHITECTURE §16 |
| Open and due dates, extensions and a late policy (accept, refuse, or a penalty per day with a cut-off) | Done (8d) | Console: the assignment's *Settings* tab; the dates go to the LMS grade column |
| Set a project: a brief and the parts it is marked on (no notebook, no rubric) | Done (8g) | Console: *New project* on the course's assignments tab; the project's *Project* tab to change it. Private student repositories need `AITA_GITHUB_TOKEN` on the server (ARCHITECTURE §9.5) |
| Review and mark projects part by part, with AI review drafts | Done (8g) | Console: *Draft AI reviews* on the project's submissions, then each submission's marks form (the AI never marks) |

### 4.3 During the assignment

| Action | Status | How |
|---|---|---|
| Read a student's conversations with the tutor | Done | Console: *Assignment → Conversations* |
| Turn the tutor off for the course | Done | Console: *Course → Settings* |
| Allow students' own AI agents (MCP) | Done (switch), then Planned (7c) | Console: when uploading, or *Assignment → Questions*; only if the institution allows it. The MCP server itself is phase 7c |
| Progress and usage at a glance | Partly done | Submitted, graded and released counts per assignment; per-course usage is on the institution's *Usage* tab. Waiting regrade requests show on the assignment and the *Regrades* tab. A course dashboard is still to come |

### 4.4 Grading

| Action | Status | How |
|---|---|---|
| Grade all or some submissions with the AI grader | Done | Console: *Assignment → Submissions* (new ones, or regrade all), with live progress |
| Look at submissions and grades | Done | Console: *Assignment → Submissions*, and each student's answers with marks and feedback |
| Accept AI grades, or change a mark and feedback by hand | Done (8b) | Console: *Accept N AI grades* on *Assignment → Submissions*; on a submission, *Change the marks* per question (the AI's result stays beside it, and *Back to the AI grade* undoes it), *Regrade this answer* or *Regrade with the AI* for the student, and the history of changes |
| Release grades to students (and withdraw them) | Done | Console: *Assignment → Submissions* |
| Push grades to the LMS gradebook | Done | Automatic on release when the course is linked to an LMS; *Resend grades to the LMS* in the console |
| Handle regrade requests | Done (8b) | Console: the course's *Regrades* tab lists waiting requests; on the submission, accept with new marks (an instructor can release at once) or decline with a note. Changes reach students and the LMS at the next release. *Settings* sets how many requests a student gets per question (default 1, 0 turns them off) |

---

## 5. Student

| Action | Status | How |
|---|---|---|
| Join a course | Done | From the LMS (automatic), or the course's join link (`/console/join/{code}`, or pasted on the console home page), then wait for approval |
| See the course page: description, links, announcements, assignments with their own status and grade | Done | Console: the course's *Overview*; a student with one course starts there |
| Get the assignment notebook | Done | Console: the assignment page's *Download the notebook*, with steps for JupyterLab and Colab (Colab can't open a signed-in URL, so the student uploads the file there); LMS activity link; `GET …/assignments/{aid}/notebook` |
| Sign in from the notebook | Done | Sign-in link, or a *connect key* from the console's assignment page or the LMS page |
| Ask the tutor, per question, with the notebook as it is | Done | Colab/Jupyter: `import aita; aita.panel()`. JupyterLab: the AI-TA side panel (follows the current question) |
| Keep one conversation across Colab and JupyterLab | Done | Conversations are stored on the server; the console's assignment page lists them |
| Submit | Done | *Submit* in either panel |
| See grade and feedback after release | Done | Console: the assignment page (marks and feedback per question; closed assignments stay listed); the panel; the LMS gradebook |
| See the kind, open and due dates (with their extension) and the late rule | Done (8d) | Console course and assignment pages; one line under the title in both panels |
| Hand in a project: a PDF write-up and a GitHub repository with an outputs directory | Done (8g) | Console: the project page's submit form; the commit is pinned when submitted |
| Ask the tutor from the web | Done (8g) | Console: *Ask the tutor* on a project page; a message box on every conversation page |
| Request a regrade | Done (8b) | After release, *Ask for a regrade* under a question on the console's assignment page, or *ask for a regrade* in either panel, with a reason; the answer appears in the same place |
| Use their own AI agent with the tutor's rules | Planned (7c) | MCP server, when the instructor allows it |
| v1 notebooks with `show_teaching_assist_button` | Done | `aita.compat` keeps them working |

---

## 6. Python environments (phase 8e)

**What happens today.** AI-TA does not manage Python environments. A notebook names its kernel in `metadata.kernelspec` (for example `cp220_2025`, shown as "CP220-2025 environment"). When the notebook opens, JupyterLab starts the kernel of that name. If the machine does not have it, JupyterLab asks the student to pick one. The kernel is registered on each machine, in a `kernel.json` under `~/.local/share/jupyter/kernels/<name>/` that points to a Python interpreter, usually a conda environment. A notebook released by AI-TA keeps the instructor's `metadata.kernelspec`, so students' notebooks ask for the instructor's kernel name. Colab ignores kernelspecs: it has one runtime, and notebooks install what they need with `%pip install`.

**Making a new course environment on your own machine:**

```bash
conda create -n cp260_2026 python=3.12
conda activate cp260_2026
pip install ipykernel numpy matplotlib ...        # or: conda env update -f environment.yml
python -m ipykernel install --user --name cp260_2026 --display-name "CP260-2026"
```

Then choose *Kernel → Change Kernel → CP260-2026* in each notebook and save it. Keep the package list in an `environment.yml` (or `requirements.txt`) so it can be rebuilt.

**As built (8e, 2026-12-10).** The course owns its environment, and AI-TA delivers it:

1. **Setting it.** The instructor sets the course environment in the console (*Course → Settings → Python environment*, or `PATCH /v2/courses/{ch}` with `environment`). It has:
   - a kernel name and a display name;
   - the `environment.yml` or `requirements.txt`, typed in or loaded from a file;
   - a link to setup instructions, such as the course starter repository;
   - optionally, a Colab package list.
2. **Released notebooks.** Every notebook students download names that kernel in `metadata.kernelspec`, so JupyterLab starts the course environment. With Colab packages set, the notebook also begins with a locked setup cell. In Colab it installs `aita-client` and those packages and shows the tutor panel; anywhere else it does nothing. Both are applied at download (`src/v2/environment.py`), so changing the environment needs no re-upload.
3. **The course page** shows students a *Setting up* box: the kernel, a download of the file, and the commands that build the environment and register the kernel.
4. **The starter repository** (for CP260: `cp260-2027-starter`) holds the same `environment.yml`, with JupyterLab, `jupyterlab-aita`, `jupyterlab-git` and the course packages, plus setup steps for Windows, macOS and Linux.
5. **A shared JupyterHub** for students whose laptops can't run the environment: [JUPYTERHUB.md](JUPYTERHUB.md) (The Littlest JupyterHub on one VM, GitHub sign-in for the class, the course environment as the course kernel, the AI-TA panel installed).

Later: `aita setup <course>` to build the environment and register the kernel in one step, and one hub image per course (repo2docker) offered as a hub profile.

---

## 7. Order of work

Decided 2026-12-08, for the first real course in January 2027 (it uses no LMS; see IMPLEMENTATION_PLAN, "The January 2027 course"):

1. **Web console** (phase 8), with course join links.
2. **Assignment kinds and dates** (8d, done 2026-12-09): labs with the tutor, quizzes without it.
2a. **Projects** (8g, done 2026-12-09): a PDF write-up and a GitHub repository, marked by staff part by part with AI review drafts.
3. **Instructor mode in the JupyterLab panel** (phase 7, step 3): upload, preview, AI help writing questions and rubrics.
4. **Grade review and regrades** (8b, done 2026-12-10).
5. **A staging dry run, then the production cut-over** (phase 10).
6. Afterwards: course prompts and material (8c), the rest of course environments (8e: `aita setup`, hub images), instructor mode for Colab, MCP (7c), adaptive delivery (7d).
