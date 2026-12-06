"""Live smoke test of the v2 LLM seam against Vertex AI (not run in CI).

    GOOGLE_CLOUD_PROJECT=ai-ta-486602 python scripts/v2_llm_smoke.py [--token "$(gcloud auth print-access-token)"]

Streams a tutor reply, then runs the hidden-assessment JSON call, and prints
the models used and token usage.
"""

import argparse
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import model_registry  # noqa: E402
from v2 import tutor  # noqa: E402
from v2.llm import GenaiLLM, Message  # noqa: E402


async def main(token: str | None) -> None:
    os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "true")
    os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "global")
    if token:
        from google import genai
        from google.oauth2.credentials import Credentials
        model_registry._genai_client = genai.Client(
            vertexai=True, project=os.environ["GOOGLE_CLOUD_PROJECT"], location="global",
            credentials=Credentials(token))
    llm = GenaiLLM()
    text, model, usage = "", None, None
    async for ev in llm.stream("tutor", "You are a concise tutor. Never give full solutions.",
                               [Message.text("user", "{The question is} How many DOF does a rigid body in 3D have?\n\n"
                                                     "{Student's answer is} Three.\n\n{Student's comment is} Am I right?")]):
        text += ev.text
        model, usage = ev.model or model, ev.usage or usage
    print(f"tutor model={model} usage={usage}\n{text}\n")
    c = await llm.generate("utility", tutor.ASSESSMENT_SYSTEM,
                           [Message.text("user", "Question dof: DOF of a rigid body?\nRubric: Six.\n"
                                                 "Learning objectives: dof\nStudent's answer: Three.\n"
                                                 "Student's comment: Am I right?\nTutor's reply: " + text)],
                           json_schema=tutor.ASSESSMENT_SCHEMA)
    print(f"assessment model={c.model} usage={c.usage}\n{tutor.parse_assessment(c.text, ['dof'])}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--token")
    asyncio.run(main(ap.parse_args().token))
