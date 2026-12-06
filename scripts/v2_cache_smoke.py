"""Live check of explicit context caches on Vertex (not run in CI).

    GOOGLE_CLOUD_PROJECT=ai-ta-486602 python scripts/v2_cache_smoke.py [--token "$(gcloud auth print-access-token)"]
        [--model gemini-...]

Builds a real tutor prompt for one question (course prompt, rules, question,
rubric and ~6k tokens of course material), then streams turns from two
students the way the API does: student A twice, then student B. Prints, per
turn, the model, whether an explicit cache served the prefix, and the
``cached_tokens`` Vertex reported. The cache is deleted at the end.
"""

import argparse
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from aita_format import Assignment, Question  # noqa: E402

import model_registry  # noqa: E402
from v2 import llm_cache, tutor  # noqa: E402
from v2.llm import GenaiLLM  # noqa: E402

MATERIAL = " ".join(
    f"Section {i}: A rigid body in three-dimensional space has six degrees of freedom: three translational "
    f"along x, y and z, and three rotational (roll, pitch, yaw). Constraints such as joints remove degrees "
    f"of freedom; a revolute joint leaves one, a spherical joint three. Example {i} applies Gruebler's "
    f"formula M = 6(N - 1 - J) + sum(f_i) to a manipulator with N links and J joints."
    for i in range(110))


async def main(token: str | None, model: str | None) -> int:
    os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "true")
    os.environ.setdefault("GOOGLE_CLOUD_LOCATION", "global")
    if token:
        from google import genai
        from google.oauth2.credentials import Credentials
        model_registry._genai_client = genai.Client(
            vertexai=True, project=os.environ["GOOGLE_CLOUD_PROJECT"], location="global",
            credentials=Credentials(token))
    caches = llm_cache.ContextCaches(llm_cache.MemoryRegistry(), model_registry._client)
    llm = GenaiLLM(caches=caches)
    q = Question(id="dof", points=2, prompt="How many degrees of freedom does a rigid body in 3D have? Explain.",
                 response="Six: three translations and three rotations.")
    a = Assignment(format="nbgrader", questions=[q], title="Kinematics")
    course = {"course_name": "Robotics", "course_topics": "kinematics"}
    turns = [("A", "I think it is three, since there are three axes?"),
             ("A", "Oh, so do rotations count separately?"),
             ("B", "Is it six?")]
    histories: dict[str, list[dict]] = {"A": [], "B": []}
    print(f"estimated prefix tokens: {llm_cache.estimate_tokens(tutor.system_prompt(course) + MATERIAL, [])}")
    handle_names = set()
    for who, msg in turns:
        system, prefix, messages = tutor.build_tutor_request(course, a, q, histories[who], None, msg, MATERIAL)
        text, use, cache, used = "", None, None, None
        async for ev in llm.stream("tutor", system, messages, preferred=model, prefix=prefix,
                                   cache_label="smoke/kinematics/dof"):
            text += ev.text
            use, used = ev.usage or use, ev.model or used
            cache = ev.cache or cache
        if cache:
            handle_names.add(cache["name"])
        print(f"student {who}: model={used} cache={'created' if cache and cache['created'] else ('hit' if cache else 'none')}"
              f" input={use.input_tokens if use else '?'} cached={use.cached_tokens if use else '?'}"
              f"\n   {text.strip()[:110]!r}")
        histories[who] += [{"role": "student", "text": msg}, {"role": "tutor", "text": text}]
    print("cache stats:", llm_cache.summary(caches.stats))
    errors = [d.get("error") for d in caches._registry.docs.values() if d.get("error")]
    if errors:
        print("cache errors:", errors)
    for name in handle_names:
        await model_registry._client().aio.caches.delete(name=name)
        print("deleted", name)
    return 0 if handle_names else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", default=None)
    ap.add_argument("--model", default=None, help="model to prefer (default: the tutor chain)")
    args = ap.parse_args()
    sys.exit(asyncio.run(main(args.token, args.model)))
