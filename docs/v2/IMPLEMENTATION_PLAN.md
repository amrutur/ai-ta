# AI-TA v2 Implementation Plan

Design: [ARCHITECTURE.md](ARCHITECTURE.md). Branch: `v2`, based on `main` (after PR #5).

**Status (2026-12-06):** phases 0–4 and 4b (workspace sync, media, caching) done; next is phase 5 (LTI 1.3 core).

Decisions taken (2026-12-05):
- the JupyterLab side panel is the primary UI; Colab keeps an in-notebook chat widget; VS Code comes later;
- adaptivity is out of scope for v2.0, but its hooks (interaction log, hidden assessment, objectives, item bank, policy stub) are built in;
- the client moves into this repo (monorepo);
- Moodle is the first LMS;
- we read nbgrader, Otter and legacy formats;
- v1 keeps working beside v2.

Each phase is a commit or small series of commits, with tests, and leaves `main` deployable. All v2 routes live under `/v2` and are mounted by `api_server.py`. Mounting is behind `ENABLE_V2=1` until Phase 7.

| # | Phase | Deliverables | Acceptance |
|---|---|---|---|
| 0 | Monorepo scaffolding | `packages/` layout, root `Makefile` targets (`test-format`, `test-client`), CI runs all package tests, Dockerfile installs `packages/aita-format` | CI green; server image builds |
| 1 | `aita-format` | Normalized `Assignment`/`Question` model (incl. `objectives`); readers for nbgrader v3, Otter and legacy; `detect_format`; output trimming; JSON round-trip | Fixture notebooks for all three formats (instructor and student variants) parse to the expected model; legacy parser matches `colab_grading_client.parse_notebook` on the repo's example notebooks |
| 2 | v2 core: identity and authorization | `src/v2/store.py`, `authz.py` (`require_platform_admin`, `require_org_role`, `require_course_role`, v1-field compatibility), `device_auth.py` (device flow + activation page), `/v2/me` | Unit tests: role ordering, v1 implicit memberships, pending vs active, device-flow happy path, expiry, slow_down, denial |
| 3 | v2 course and assignment APIs | Platform: orgs CRUD and approval, `platform_roles`. Org: instructor approval. Course: create (approved instructors), members (invite/approve/remove, roster CSV), `open_enrollment`, enrollment requests. Assignments: upload instructor notebook (any format), stored normalized and mirrored to v1 `Notebooks` | Endpoint tests per role (allowed and forbidden matrix) |
| 4 | v2 threads, tutor and submissions | Threads and turns (§9.1) with snapshots; `/v2/threads/{id}/messages` streaming deltas (NDJSON); server-side parsing; enrollment check; rubric from stored assignment; hidden per-turn assessment (structured output); `interaction_events` log; `/v2/submissions` (notebook upload → grade with existing scorers); usage ledger and per-org quota; `next_activity` stub | Tests with mocked runner: snapshot extracted for the active question; prompt contains history/question/answer/rubric and never leaks rubric to the student; student without membership gets 403; turn, assessment and usage events written; quota exhausted gets 402 with a public message |
| 4b | Workspace sync, media and caching (ARCHITECTURE §15) | **Step 1:** in-process caches (course, org, platform config, parsed assignment), parallel reads, bounded recent-turn query, prompt reordered for implicit caching (question block + per-thread RAG in the system instruction). **Step 2:** items and roles at publish (`aita_format.segment`), stamped student notebook (`GET …/notebook`), stamp-based answer extraction, item-keyed workspaces with incremental cell sync (`base_rev`, 409 resync, piggybacked on tutor messages), prior items in the prompt, submission from the workspace, structured cell results (`application/vnd.aita.result+json`, for device and simulator state) carried to the tutor and grader. **Step 3:** blob store (`blobs:check`, signed upload URLs to a staging path, `/complete` verifies size, type, LiDAR header and sha256), `media_limits` in platform config with Firestore and per-course overrides, instructor media extracted at publish and re-inlined for plain clients, images to the model as `gs://` parts (message attachments and workspace output images). **Step 4:** media processor (image resize and GIF conversion; audio/video durations from container headers, video clipped and sampled through `video_metadata`, long audio refused; LiDAR: PLY/PCD/LAS/LAZ → canonical PLY with offset-preserving coordinates, rendered BEV/front/range views + summary; reprocess endpoint; every kind reaches the model). **Step 5:** explicit context cache per question block (shared by all students on a question; per-question course material), also covering large instructor assets — raised in priority because implicit caching proved unreliable and absent for streamed calls (§15.5) | Step 1: reads per message are bounded and parallel; the system instruction is identical across turns of a thread; live script reports `cached_tokens` per turn (2026-12-06: implicit caching gave no hits on streamed turns, see §15.5). Step 2: all three formats segment and stamp; answers read from stamps survive edited prompts and added cells; second turn uploads only changed cells; resync path; tutor prompt contains the earlier part's answer; manifest hashes match released cells; results reach the tutor and grader and change the hash. Step 3: duplicate upload skipped; over-limit refused; forged hash refused; type sniffing; per-course limits; instructor images round-trip; live script checks GCS operations, signed URLs and Vertex reading `gs://` (2026-12-06: storage and Vertex ok; signing awaits the Token Creator grant). Step 4: fixture PCD (all three encodings) and LAS/LAZ convert to PLY with points preserved; durations match ffmpeg-made files; corrupt media is stored but marked failed; 2M points process in a few seconds; live: Vertex honours `end_offset` and low resolution on a `gs://` video (2026-12-06). Step 5: second student's turn on the same question reports cached tokens (live 2026-12-06, gemini-3.5-flash: 5,887 of 5,912 input tokens cached on a streamed turn); one cache per question across instances; fallback and expiry resend uncached; creation billed once |
| 5 | LTI 1.3 core | Registrations (admin API), `/v2/lti/login`, `/v2/lti/launch` (resource link), `/v2/lti/jwks`, context→course mapping, role mapping, nonce/state store, tool key loading (Secret Manager or env PEM) | Mock-platform test suite: valid launch, bad signature, wrong aud, replayed nonce, unknown deployment, expired token, role mapping |
| 6 | LTI Advantage | Deep Linking (assignment picker + signed response), AGS (token via client_credentials JWT assertion; line items; score publish on grade release), NRPS roster sync | Mock-platform tests for token request, score payload, NRPS paging; manual test script against Moodle in Docker (`docs/v2/MOODLE_DEV.md`) |
| 7 | Clients | `packages/aita-client`: device-flow login and token cache, thread API, Colab/plain-Jupyter chat widget (anywidget), notebook access per environment, output trimming, v1 `show_teaching_assist_button` shim. `packages/jupyterlab-aita`: JupyterLab 4 side panel (active notebook/cell tracking, question to thread mapping, streaming, submit, instructor mode). Optional `packages/jupyter-ai-aita` persona | Python unit tests with fake environments; extension unit tests (jest) for cell to question mapping and stream parsing; Galata (Playwright) smoke test that the panel opens and a mocked reply renders; manual test in JupyterLab 4 and Colab |
| 7c | MCP server | `/v2/mcp` remote MCP server (Streamable HTTP, bearer = device-flow JWT) with the student and instructor tools of ARCHITECTURE §8.5; per-assignment `allow_agents`; turns tagged `client: mcp` | Tests via the `mcp` client SDK against the mounted app: tool listing per role, `ask_tutor` reaches the thread pipeline, rubric never returned, `allow_agents=false` blocks access; manual test from Claude Code (`claude mcp add --transport http ...`) |
| 7d | Adaptive delivery (ARCHITECTURE §16; after phase 7) | Content graph (nodes = items, guarded / tutor-chosen / default edges, validation at publish), per-student path, `POST …/advance` and `cells` stream events, raw metrics materialised from the interaction log, pluggable scoring models (`rubric_sum`, `mastery`, `completion`, `weighted`); for devices and simulators (§16.5): declared result fields, signed simulator results, per-student simulator tokens, execution events | Graph validation errors; guard evaluation; tutor choice limited to defined edges; metrics recomputed from the log match live ones; scores recomputed when the model changes |
| 7b | VS Code panel (later) | VS Code extension with a webview chat panel over the same thread API | Manual test |
| 8 | Dashboards | Platform admin pages (orgs, LTI registrations, model registry, usage), instructor pages (members, enrollment queue, assignments, grade release) | Rendered-HTML tests in the style of `test_instructor_dashboard.py` |
| 9 | Payments | Stripe customer per org, metered usage push from `usage_daily`, plan limits → `quota` | Stripe test-mode integration tests |
| 10 | Cut-over | `ENABLE_V2` on by default; v1 client prints a deprecation notice that points to `aita-client`; v1 routes removed after the term ends | — |

## Order and scope for this branch

Phases 0–5 and 7 (client package and JupyterLab panel) are implemented on this branch first: they form the critical path, and each can be tested without external systems. Phase 6 needs a live Moodle for real confidence, so it gets protocol code plus mock tests and a Moodle dev guide. Phases 8–10 follow in later PRs.

## Testing strategy

- `aita-format` and `aita-client` are pure Python and fully unit-tested without GCP.
- Server v2 tests use the existing `conftest.py` mock-config approach, plus an in-memory Firestore fake (`tests/v2/fake_firestore.py`), so authorization and data flows are exercised for real rather than through call-assertion mocks.
- LTI tests generate RSA keys at test time and act as the platform: they sign launches and serve the JWKS through a patched `PyJWKClient`.
- Live checks (Vertex, Moodle) are scripts under `scripts/`, not CI.

## Risks

| Risk | Mitigation |
|---|---|
| Jupyter AI persona API is young (persona-manager 0.x; routing changed in 3.1) | Keep the persona thin (relay only), pin compatible ranges, put all logic server-side |
| Reading the live notebook in Jupyter requires a save | Client checks the file's mtime against the kernel's last execution and prompts to save; optional `ipylab` save |
| LMS email privacy settings | Synthetic LTI ids plus instructor-driven linking |
| Firestore cost of the usage ledger | Daily rollups; raw events TTL; one write per LLM call |
| JupyterLab extension build toolchain (Node, jlpm) adds CI time | Prebuilt extension wheel built in a separate CI job, only when `packages/jupyterlab-aita` changes |
| Two APIs during the transition | v2 reuses v1 services (scoring, RAG, sessions); v1 frozen except bug fixes |
