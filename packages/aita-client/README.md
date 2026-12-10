# aita-client

The AI-TA notebook client: a tutor panel for Google Colab, Jupyter Notebook, JupyterLab and VS Code notebooks, plus a small Python API for scripts. JupyterLab users get a richer side panel from `jupyterlab-aita`; this package is what runs everywhere else.

## Students

Open the notebook your course gave you (it was downloaded from AI-TA, so it knows the server, course and assignment). Run:

```python
%pip install aita-client
import aita
aita.panel()
```

The panel shows:

- **Sign in.** Press *Sign in* and approve the link that appears, or paste a *connect key*: the AI-TA console shows one on each assignment page, and so does your LMS when you open the activity. You stay signed in on this machine for about 12 hours.
- **A question selector** and the conversation for that question. Each question has its own conversation; *General* is for the assignment as a whole. The conversations are kept on the server, so they follow you between Colab and JupyterLab.
- **Ask.** Your message goes to the tutor with your current answers, and the reply appears as it is written.
- **Submit**, and your grade and feedback once the instructor releases them.
- **Ask for a regrade** under a released question, with a reason. The answer appears in the panel.

If the panel says the AI-TA server needs a newer `aita-client`, run `%pip install -U aita-client` and restart the session (Colab: *Runtime → Restart session*).

In Colab the panel reads your notebook as it is on screen. In Jupyter and VS Code it reads the saved file, so save (Ctrl+S) before asking; the panel reminds you when the file is older than your last run.

## Scripts

```python
import json

import aita

api = aita.login("https://ai-ta.example.org")          # device flow, or connect_key="…"
api.assignments("iisc2026cp260")
s = aita.Session(aita.Target("https://ai-ta.example.org", "iisc2026cp260", "hw1"), api.token,
                 read_notebook=lambda: json.load(open("hw1.ipynb")))
for event in s.ask("q1", "Is my answer complete?"):
    print(event)
```

`AITA_TOKEN`, `AITA_SERVER`, `AITA_COURSE` and `AITA_ASSIGNMENT` in the environment fill in what the notebook does not say. Tokens are cached in `~/.config/aita/credentials.json` (`AITA_CREDENTIALS` overrides the path).

## v1 notebooks

Notebooks written for `colab_grading_client` keep working: `aita.compat` provides `authenticate`, `show_teaching_assist_button` and `show_submit_eval_button` with the v1 signatures. The first call shows the panel; later question buttons turn the panel to their question.

```python
from aita.compat import authenticate, show_teaching_assist_button, show_submit_eval_button
```

## How it talks to the server

- Notebooks downloaded from AI-TA are *stamped* (every cell carries `metadata.aita`). For these, each message carries an incremental **workspace sync**: only cells whose content hash changed since the server last saw them, plus deleted cells and the new order (ARCHITECTURE §15.2). The reply's `start` event returns the new revision. If another device synced in between, the server answers 409 and the client reloads the manifest and resends the difference.
- Other notebooks (nbgrader, Otter, v1) are sent whole, with large outputs trimmed.
- Replies stream as NDJSON: `start`, `heartbeat`, `delta`, then `done` or `error`.

## Development

```bash
pip install -e packages/aita-format -e packages/aita-client
pytest packages/aita-client/tests          # unit tests with fake environments
pytest tests/v2/test_client_e2e.py          # the client against the real v2 app, in process
```
