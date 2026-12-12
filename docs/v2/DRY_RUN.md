# Staging dry run

The January 2027 course runs through its whole workflow on staging before production (IMPLEMENTATION_PLAN.md, order item 8). The run has three parts:

- **Part A** is a script that drives the API as each role, with the real model and the released client. It finds server problems in a few minutes.
- **Part B** is a checklist that people work through on real laptops and a phone, in the console and the panels. It covers what a script cannot check: installation, the UI, media from a phone, and projects on GitHub.
- **Part C** records what failed and what was fixed.

The dry run passes when Part A passes and every Part B row is marked pass, or has a fix that was checked again after a redeploy. Phase 10 (production) then repeats a short version with one test student.

## Before you start

1. **Redeploy staging** from `v2` (DEPLOYMENT.md, *Staging service → Redeploying staging*). Use no `--env-vars-file` and no `--set-env-vars`. This picks up 7.3 (author mode), 8f (client version check), 8e (course environments) and 8b (grade review and regrades).
2. **Data migration.** Run `scripts/v2_backfill_org_index.py` on `ai-ta-staging`, then record it in the table in DEPLOYMENT.md. Run it without `--apply` first to see what it would change.
3. **GitHub token for projects.** Needed only if a test project uses a private repository (DEPLOYMENT.md, *GitHub access for projects*). With a public test repository you can leave it for later. Production needs it before the first project.
4. **The starter repository on GitHub.** Students clone it in B3, so `cp260-2027-starter` has to be on GitHub, at least as a private repository that the test accounts can read.
5. **Accounts.** Each role is a Google account:

   | Role | Account | Notes |
   |---|---|---|
   | Platform admin | `ADMIN_EMAIL` of the staging service | Can also act as the instructor |
   | Instructor | yours, or a second account | |
   | TA | optional, a separate account | Grades and answers regrade requests |
   | Student 1 | a separate account | Laptop 1 |
   | Student 2 | optional, a separate account | Laptop 2; a second row in the grade tables |

   Use a separate browser profile or private window for each account, so sign-ins do not mix.
6. **Devices.** Laptops running Windows, macOS and Linux (one student can use more than one). A phone with a sensor-logging app, as in the starter README section 5.

Set `STAGING_URL` as in DEPLOYMENT.md, step 1.

## Part A: the API pass (script)

```bash
pip install -U aita-client                 # the released client, 0.2.0 or newer
python scripts/v2_dry_run.py --server "$STAGING_URL" --tokens ~/.aita-dry-run.json            # admin, instructor, student
python scripts/v2_dry_run.py --server "$STAGING_URL" --tokens ~/.aita-dry-run.json --with-ta  # also a TA
```

The first run prints a sign-in link for each role. Open each link in the browser profile of that role's account, press **Approve**, and wait for *Connected*. The script then continues.

- Tokens are saved in `~/.aita-dry-run.json` (mode 600). A rerun signs in only when a token has expired. Delete the file when the dry run is over.
- `--same-instructor` makes the admin account act as the instructor too.

The script checks these, in order, and stops at the first failure:

1. The server is up, and its client-version check accepts the installed client.
2. Each token belongs to the account named for its role, and the student is a separate person.
3. The org `dryrun` exists and is active. The admin creates it the first time.
4. The instructor is added to the org.
5. The instructor creates a new course, `Dry run <time>`, and turns on its join link.
6. The student joins with the link. Their membership is pending until the instructor approves it. With `--with-ta`, the TA is also added to the course.
7. The instructor uploads and publishes a two-question nbgrader lab.
8. The student downloads the lab, answers both questions, and asks the tutor one question through `aita-client`. The reply is streamed by the real model and appears in the history.
9. The student submits.
   The instructor also submits the lab. The assignment reports the instructor's role, and their submission is flagged as a staff test, listed apart from the student's and left out of every release below.
10. Staff grade the submission with the real model. Both questions get marks and nothing reports an error.
11. The instructor changes one question's mark. The change appears in the audit trail.
12. The instructor releases the grades, and the student sees the changed mark.
13. The student asks for a regrade on that question. A second request on the same question is refused.
14. Staff (the TA if there is one) find the request in the queue and accept it with new marks. Until the next release the student still sees the old mark, the request shows as accepted, and the submissions table shows *Changed since release*.
15. The instructor releases again, and the student now sees the new mark.

At the end it prints the course and its console link. Every run makes a new course and deletes nothing. Part B can use the course from Part A or create its own.

## Part B: by hand

Mark each row *pass*, *fail* (with a line in Part C) or *skipped* (with a reason).

### B1. Org and course (console, instructor)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | Sign in to `$STAGING_URL/console` as the admin; open the org; add the instructor (if not done in Part A) | The instructor sees the org on their console home | |
| 2 | As the instructor, create the course for real: name, topics, description, links | It appears under the org, with a course page | |
| 3 | Settings: paste the starter repository's `environment.yml`, kernel name `cp260-2027`, setup URL (the starter repository), Colab packages | The student's *Setting up* box shows them (B2) | |
| 4 | Settings: *Regrade requests per question* = 1 (the default) | Saved | |
| 5 | Turn on the join link; copy it | The link opens a join page | |
| 6 | Post an announcement | Students see it on the course page | |

### B2. Joining (console, students)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | Each student opens the join link and asks to join | The page says the request is waiting for the instructor's approval | |
| 2 | The instructor approves them under *Members* | The students see the course dashboard | |
| 3 | A student reads the *Setting up* box | It shows the environment file and the setup link | |
| 4 | Add the TA under *Members* | The TA sees the course and its *Regrades* tab, but no settings | |

### B3. Installing on a laptop (students)

Follow the starter README, sections 1 to 4a (and 4b for VS Code). Do it on each OS:

| # | OS | Pass when | Result |
|---|---|---|---|
| 1 | Windows | Environment created; `jupyter lab` opens; the course kernel is listed; the AI-TA panel shows *jupyterlab-aita 0.2.0* (or newer) and signs in with the browser link | |
| 2 | macOS | same | Pass 2026-12-12 (Intel i9, macOS 26.6.2, Miniforge): environment, JupyterLab, kernel, Lab 0, panel 0.2.1. Panel sign-in still to do, in B5 |
| 3 | Linux | same | |
| 4 | Colab (any browser) | The downloaded notebook's setup cell installs the course packages and `aita-client`; the chat widget signs in | |
| 5 | VS Code (any OS, after row 1, 2 or 3) | Starter README section 4b: the `cp260-2027` kernel is offered; Lab 0 runs; in a notebook downloaded from AI-TA, `aita.panel()` shows in VS Code's colours, signs in, asks and gets a streamed reply after a save, and submits; Source Control commits and syncs to the student's repository. Not tried yet | |

Note how long the environment takes to create on each machine, and anything a student had to work out alone. Those notes go into the starter README.

### B4. Writing labs (JupyterLab panel, instructor)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | Open a new notebook; switch the panel to instructor (author) mode; ask the AI to draft a question and its rubric | A draft appears with reasonable marks. This is the first test with the real model; until now only fakes were used | |
| 2 | *Check* the notebook | Warnings make sense, for example marks written outside the bold in the legacy format | |
| 3 | *Preview* as a student, then upload and publish as a **lab** with open and due dates | Students see it under the course, with its dates | |
| 4 | Upload a **quiz** with the tutor off | Students see it; the tutor refuses there (B6) | |
| 5 | Upload a **practice** assignment | Not graded; no grade button | |

### B5. A lab with the tutor and phone data (panel, students)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | Download the lab from the panel (or the console) and open it | The notebook opens on the course kernel | |
| 2 | Ask the tutor about a question, then about the whole assignment | Replies stream; they hint rather than hand out the answer; history survives reopening the notebook | |
| 3 | Record phone sensor data (CSV) and load it in a cell; ask the tutor about the plot | The tutor sees the cell's outputs | |
| 4 | Attach a phone photo (up to 10 MB) and ask about it | Accepted; the reply refers to the image | |
| 5 | Attach a phone video: one under 100 MB and 2 minutes, then one over 100 MB | The first works. The second is refused with a clear message giving the limit | |
| 6 | Attach a LiDAR scan or point cloud (PLY or PCD, under 50 MB) | Accepted and converted; the tutor can describe it | |
| 7 | Work on the same lab from a second machine or from Colab | Work from both appears; no lost answers | |
| 8 | Submit from the panel | Shows *Submitted*, with answered and blank questions | |
| 9 | Submit after the due date (move the due date or give an extension in the console) | Late handling follows the lab's late policy; an extension makes it on time | |

Phone files are larger than the test files used so far. If a real recording is refused or is slow, write down its size and length. Media limits can be changed per course (DEPLOYMENT.md, *Media uploads*).

### B6. A quiz (students)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | Open the quiz and try the tutor | The tutor is refused, with a message saying it is off for this assignment | |
| 2 | Submit before the due date | Submitted | |

### B7. A project (students, staff)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | The instructor creates a project with a brief and 2 or 3 parts, and publishes it | Students see the brief and the parts | |
| 2 | A student pushes a repository (code, a markdown report, an `outputs/` directory) and submits a PDF write-up and the repository URL | The submission shows the pinned commit | |
| 3 | With a private repository: submit it | Works only when the GitHub token is set (Before you start, step 3); otherwise the message says why | |
| 4 | Staff draft AI reviews (*Draft AI review*) | One draft comment per part; no marks from the AI | |
| 5 | Staff enter marks per part, then release | The student sees marks and feedback per part | |
| 6 | The student asks for a regrade on one part; staff answer it; release again | As for labs (B8) | |

### B8. Grading, review and regrades (console and panel)

| # | Do | Pass when | Result |
|---|---|---|---|
| 1 | Grade the lab (*Grade new submissions*) for both students | Progress streams; every submission is graded or listed with errors | |
| 2 | Read the AI's marks and feedback on a submission; change one question by hand, with a reason | The *Review* column shows *changed*; the history lists the change | |
| 3 | *Back to the AI grade* on that question | The AI's marks return; the history records it | |
| 4 | Regrade one question with the AI (*Regrade this answer*) | Only that question changes; a hand change elsewhere stays | |
| 5 | *Accept N AI grades* | The rest show *reviewed*; any with errors are listed and left out | |
| 6 | Release grades | Students see marks and feedback in the console and in the panel | |
| 7 | Change a mark after release | The table shows *Changed since release*; students still see the released mark | |
| 8 | A student asks for a regrade from the **panel** (0.2.0) and another from the **console** | Both appear under *Regrades*; a second request on the same question is refused | |
| 9 | The TA declines one request with a note; the instructor accepts the other with new marks and *Release the new grade to the student now* ticked | The student sees the note; the accepted mark is visible at once | |
| 10 | Release again | Every changed grade is released | |

### B9. A JupyterHub (optional)

Only if some students will use a shared hub. Follow `docs/v2/JUPYTERHUB.md` on a small VM. Then repeat B3 row 1 and B5 rows 1, 2 and 8 in the hub. The guide has not been tried on a real VM yet.

## Results

| Date | Part | Result |
|---|---|---|
| 2026-12-11 | A, against the staging revision with 8b; aita-client 0.2.0 from PyPI; admin and instructor one account, no TA | All 17 steps passed. Course `dryruntestdr12110144`. Tutor reply 6.5 s, AI grading 6.1 s (real model) |
| 2026-12-12 | A, after the redeploy with the staff-test fix (d1cfd8b); same accounts | All 18 steps passed (the org step is skipped when admin and instructor are one account), including the new staff-test step. Course `dryruntestdr12120700`. Tutor 6.6 s, AI grading 10.9 s for two submissions |

## Part C: issues

| # | Found in | What happened | Fix (commit) | Checked again |
|---|---|---|---|---|
| 1 | B3, Linux | `conda env create` failed: `prefix already exists`, because a `cp260` environment from an earlier offering was on the laptop | Starter repo: environment and kernel renamed `cp260-2027` (e6975ab); README says what to do when it exists (dd3e771). JUPYTERHUB.md updated to match | |
| 2 | B3, Linux | In the panel, the sign-in link ("this sign-in link") looked like plain text: JupyterLab's styles remove link colour and underline | The link is now an *Open the sign-in page* button in both panels, and all panel links are coloured and underlined; Galata test added. Reaches students with the next client release | |
| 3 | B5, Linux | Signed in to the panel as the instructor by mistake (the sign-in link opened in the instructor's browser) and submitted. Nothing said so; the submission sat among the students' and would have been released and counted | Staff tests (ARCHITECTURE §9.3): flagged, listed apart, never released, accepted in bulk, sent to the LMS or counted; the staff see their grade at once. Both panels warn staff under the title and on submit. Also fixed: the client kept the first account's view of the assignment after signing in as someone else | |
| 4 | B3, macOS (Intel i9, 16 GB, macOS 26.6.2) | `conda env create` failed with *Found conflicts!* and `UnsatisfiableError` on `osx-64` (correct for an Intel Mac). Open3D 0.20 has no Intel Mac wheel; pip falls back to 0.19.0 (universal2), and OpenCV has an x86_64 wheel. The environment solves for both `osx-64` and `osx-arm64` from conda-forge, so the Mac's conda is an older Anaconda or Miniconda with the classic solver, not Miniforge | Starter README: what the error means and how to check `conda info` (534581f). To retry with Miniforge | |
| 5 | B3, Linux, Lab 0 | The environment check took up to 5 minutes on the first run. Warm, the same imports take about 4 s; matplotlib's font cache and Python bytecode were ruled out | Each package now prints as it loads, with its time, and the lab says the first run can be slow (starter 730a175). To find the slow one on the next first run | |
| 6 | B5, phone | Sensor Logger works but needs more steps, and changing the sampling rate needs a paid subscription. phyphox worked at once | `perception_kit.phone.SensorServer` streams any Android sensor over a WebSocket, free and open source; Lab 0 part 5 and README section 5 (starter d1b422e). To try with a real phone | |
| 7 | B3, Git panel | Not clear how to set up the repository in JupyterLab's Git panel, whether a branch is needed, or whether each student has their own repository | README section 6 says the clone already is the repository, work on `main`, and the clicks to stage, commit and push (730a175). Per-student repositories come from Classroom50 (issue 8) | |
| 8 | B3, repositories | GitHub Classroom has been discontinued. Its successor, Classroom50 (classroom50.org), makes students organisation members on a secret team, sets the base permission to *No permission*, and creates one private repository per accepted assignment, copied from the template with no link back to it | One individual assignment, "Coursework", from the starter template for the whole course. README section 2 gives the accept steps; *Getting course updates* copies named files from the starter with `git checkout starter/main -- <file>`, since `git pull` can't. To test as bamrutur | Fixed 2026-12-12: assignment created and accepted as bamrutur on the Mac; clone, `git fetch starter`, Lab 0, commit and push all worked, and a course update (README, environment, course settings) was copied from the starter |
| 9 | B3, Git panel | Commit stayed grey: the notebook was modified but not staged. Committing then asked *Notebook outputs detected*; its *Clean & Commit* runs `nbconvert --clear-output --inplace`, erasing the student's outputs on disk, and its *Always* box can only save that choice. The tester also wanted GitHub commits clearly apart from AI-TA submits | README section 6: when Commit is grey, *Committing is not submitting*, and which button to choose (8854531 and the next commit). `course-settings/`, installed by `environment.yml`, sets the Git panel's `clearOutputsBeforeCommit` to false through `overrides.d`, checked against a running JupyterLab; nbstripout still keeps outputs out of commits. The hub guide installs it too | Fixed 2026-12-12: after the course update on the Mac the window no longer appears |
| 10 | B1, console | On the v2 service, `/` serves the old v1 instructor dashboard, which has no link to `/console`; the tester looked for course creation there and then tried the API docs page, whose *Try it out* writes are refused (no session or console header). A platform admin also has no link to *Register an institution* (`/console/orgs/new`): the console shows it only to people with no role | Worked around: the console address and `/console/orgs/new` given by hand; institution and CP260 created. Open: a link for platform admins, and how `/` should reach the console on v2 | |

After a fix: redeploy staging, run Part A again, and repeat the rows that failed.

## Clean-up

The dry-run org, courses and uploads stay in the staging database and bucket. They do not affect production. Remove `~/.aita-dry-run.json`. To stop the test students from appearing in a course, remove them under *Members*.
