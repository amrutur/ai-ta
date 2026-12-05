# aita-format

Reads notebook assignments written in **nbgrader** (cell metadata, schema v3), **Otter-Grader** (`# BEGIN QUESTION` cells) and the **legacy AI-TA** markers (`**Q1** (2)`, `##Ans`, `##40%`, `**Chat**`) into one model. Used by the AI-TA server, `aita-client` and the Jupyter AI persona.

```python
import json
from aita_format import read_assignment, extract_responses, trim_notebook

instructor = json.load(open("lab1_source.ipynb"))
assignment = read_assignment(instructor)           # format auto-detected
for q in assignment.questions:
    print(q.id, q.points, q.kind, q.prompt[:40])

student = json.load(open("lab1_alice.ipynb"))
answers = extract_responses(student, assignment)   # {question_id: Response}
```

| Format | Instructor notebook | Student notebook |
|---|---|---|
| nbgrader | `metadata.nbgrader` answer (`solution`), test (`grade`) and `task` cells | same metadata; placeholders (`YOUR ANSWER HERE`) stripped |
| Otter | raw or ```` ```otter ```` delimiter cells | delimiters removed by `otter assign`, so questions are located by prompt text and `grader.check("q1")` |
| legacy | `**Q<n>**`, `##Ans`, `##<p>%`, `**Chat**` | same markers |

Pure Python; the only dependency is PyYAML. Run the tests with `pytest packages/aita-format/tests`.
