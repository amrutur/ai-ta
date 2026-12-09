# jupyterlab-aita

The AI-TA tutor as a JupyterLab 4 side panel. It sits in the right sidebar next to the notebook, follows the question you are working on, and streams the tutor's replies. It works the same on a laptop and on JupyterHub.

```bash
pip install jupyterlab-aita
```

That installs the panel (a prebuilt labextension) and its Jupyter server extension. Restart JupyterLab and open the speech-bubble tab in the right sidebar.

## Students

Open a notebook downloaded from AI-TA. The panel reads the server, course and assignment from the notebook.

- **Sign in** once: press *Sign in* and approve the link, or paste a *connect key* (from the course's assignment page in the AI-TA console, or the page your LMS showed). The sign-in is shared with `aita.panel()` in the same account (`~/.config/aita/credentials.json`) and lasts about 12 hours.
- **Ask.** The panel switches to the question of the cell you are in; pick another question, or *General*, from the list at any time. Each message sends the notebook as it is on screen, unsaved edits included.
- **Submit** sends the notebook for grading. Your grade and feedback appear under it once the instructor releases them (*refresh* checks again).

Conversations are kept on the server, so they are the same in Colab (`aita.panel()`) and JupyterLab.

## Administrators (JupyterHub)

Notebooks that were not downloaded from AI-TA can still use the panel when the server, course and assignment come from elsewhere, in this order:

1. the notebook's `metadata.aita` (`server`, `course_handle`, `assignment_id`);
2. the panel settings (*Settings → AI-TA*), which a hub can set for everyone in `overrides.json`:
   ```json
   { "jupyterlab-aita:plugin": { "server": "https://ai-ta.example.org", "course": "iisc2026cp260" } }
   ```
3. `AITA_SERVER`, `AITA_COURSE` and `AITA_ASSIGNMENT` in the single-user server's environment.

*Follow the active cell* (on by default) can be turned off in the same settings.

## How it works

```
browser panel ──/aita/* (Jupyter auth)──▶ jupyterlab_aita server extension ──▶ AI-TA server /v2
```

- The browser never calls the AI-TA server. The server extension does, with `aita-client`'s `Session`, so JupyterLab gets the same token cache, incremental workspace sync and output trimming as the Colab panel, and the AI-TA server needs no CORS.
- Which question a cell belongs to: the cell stamps (`metadata.aita.item_id`) of a notebook downloaded from AI-TA, computed in the browser; for nbgrader, Otter and v1 notebooks, the server extension applies the `aita_format` readers (`POST /aita/items`).
- Replies stream as NDJSON from `/v2/threads/{id}/messages` through `POST /aita/ask`, and are rendered with JupyterLab's markdown renderer (untrusted: sanitized; LaTeX typeset).

Routes (all `POST`, JSON body `{metadata, target, ...}`): `status`, `signin` (`action`: `start` | `poll` | `key` | `cancel` | `signout`), `assignment`, `history`, `items`, `ask` (NDJSON), `submit`, `grade`. AI-TA errors keep their status, with `{"message", "upstream_status"}`.

## Development

Building the labextension needs Node 20 or newer (pip's isolated build uses the latest JupyterLab 4 builder). With an older Node, build against the JupyterLab you have installed: `pip install --no-build-isolation -e .` (needs `hatchling`, `hatch-jupyter-builder` and `editables`).

```bash
pip install -e packages/aita-format -e packages/aita-client
cd packages/jupyterlab-aita
pip install -e ".[test]"                     # builds the labextension with jlpm
jupyter labextension develop --overwrite .   # link it into JupyterLab
jlpm watch                                   # rebuild on change (second terminal: jupyter lab)

jlpm test                                    # jest: stream parsing, cell to question mapping
pytest tests                                 # server extension routes against a fake AI-TA
cd ui-tests && jlpm install && jlpm test     # Galata: the panel opens and a mocked reply renders
```
