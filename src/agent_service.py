"""
Agent orchestration and scoring logic.

Provides functions to run AI agents, score individual questions,
and evaluate entire notebook submissions.
"""

import sys
import logging
import traceback
import re
import uuid
import asyncio


from fastapi import HTTPException
from google.adk import Runner
from firestore_service import FirestoreSessionService
from google.genai import types

import model_registry
import platform_config

# ---------------------------------------------------------------------------
# Prompt-size safety: truncate oversized text to stay within LLM token limits.
# Gemini allows ~1 048 576 tokens.  1 token ≈ 4 chars.
# We reserve headroom for system prompts, so individual fields are capped and
# the total prompt is validated before sending.
# ---------------------------------------------------------------------------
MAX_TOTAL_PROMPT_CHARS = 3_000_000      # ~750K tokens – leaves room for system prompt
MAX_FIELD_CHARS        = 1_000_000      # ~250K tokens per field
MAX_OUTPUT_CHARS       =   400_000      # code outputs can be huge; cap aggressively

_TRUNCATION_NOTICE = "\n... [truncated to stay within token limits] ..."


def truncate_text(text: str, max_chars: int = MAX_FIELD_CHARS) -> str:
    """Return *text* truncated to *max_chars*, appending a notice if cut."""
    if not text or len(text) <= max_chars:
        return text
    logging.warning("Truncating text from %d to %d chars", len(text), max_chars)
    return text[:max_chars] + _TRUNCATION_NOTICE


def truncate_prompt(prompt: str, max_chars: int = MAX_TOTAL_PROMPT_CHARS) -> str:
    """Final safety net: truncate the assembled prompt itself."""
    return truncate_text(prompt, max_chars)


# Limit concurrent Gemini API calls to avoid rate-limit errors
DEFAULT_SEMAPHORE_LIMIT = platform_config.get().models.v1_concurrency  # config/platform-config.yaml
_gemini_semaphore = asyncio.Semaphore(DEFAULT_SEMAPHORE_LIMIT)
_semaphore_limit = DEFAULT_SEMAPHORE_LIMIT

def get_semaphore_limit() -> int:
    """Return the current semaphore limit."""
    return _semaphore_limit

def update_semaphore_limit(new_limit: int):
    """Replace the global semaphore with a new limit.

    In-flight requests on the old semaphore finish naturally;
    new requests use the new one.
    """
    global _gemini_semaphore, _semaphore_limit
    _semaphore_limit = new_limit
    _gemini_semaphore = asyncio.Semaphore(new_limit)
    logging.info(f"Gemini API semaphore limit updated to {new_limit}")

_MAX_RETRIES = 4
_BASE_DELAY = 2  # seconds


def _is_resource_exhausted(exc: Exception) -> bool:
    """Check if an exception is a 429 / RESOURCE_EXHAUSTED error."""
    return model_registry.is_resource_exhausted(exc)


# Upper bound on model switches per request (guards against a registry
# misconfiguration bouncing between models forever).
_MAX_MODEL_SWITCHES = 4

_alerted_models: set[str] = set()


def _notify_model_unavailable(model: str, replacement: str | None, exc: Exception) -> None:
    """Best-effort alert to the platform admin, once per model outage.

    Runs synchronously in a worker thread (SMTP is blocking) and never
    raises — alerting must not break the request that triggered it.
    """
    try:
        import config
        from email_service import send_email
        admin = getattr(config, "admin_email", "")
        key = getattr(config, "_mail_api_key", None)
        sender = getattr(config, "_from_email", None)
        if not (admin and key and sender):
            return
        body = (
            f"The AI-TA server could not use model '{model}'.\n"
            f"Requests are now falling back to: {replacement or 'NONE — all candidates failed'}.\n\n"
            f"Error: {exc}\n\n"
            "Update the model registry with POST /update_global_config "
            "(field model_registry) or fix project access in Vertex AI."
        )
        send_email(key, sender, admin, f"[AI-TA] Model unavailable: {model}", body)
    except Exception as e:  # noqa: BLE001
        logging.error("Failed to send model-unavailable alert: %s", e)


def _switch_runner_model(runner: Runner, failed_model: str | None, exc: Exception,
                         tried: list[str]) -> str | None:
    """Mark *failed_model* unhealthy and point the runner at the next model.

    The agent object is cached per (agent_type, model, course), so mutating
    ``agent.model`` makes the switch stick for subsequent requests on this
    runner too — which is what we want for a retired model.

    Concurrent requests on the same runner (e.g. /grade_notebook scoring
    questions in parallel) can all fail on the same dead model. Only the
    first one switches; the others see that ``agent.model`` has already
    moved on and simply retry with it, rather than blaming the new model.
    """
    agent_obj = getattr(runner, "agent", None)
    current = getattr(agent_obj, "model", None)
    if not isinstance(current, str) or not isinstance(failed_model, str):
        return None
    tried.append(failed_model)
    if current != failed_model and current not in tried:
        return current  # another request already switched
    current = failed_model
    newly = model_registry.mark_unhealthy(current, str(exc))
    agent_type = agent_type_for_agent_name(getattr(agent_obj, "name", ""))
    role = model_registry.role_for_agent_type(agent_type)
    nxt = model_registry.next_model(role, exclude=tried)
    if newly:
        logging.error("MODEL_UNAVAILABLE role=%s model=%s -> fallback=%s: %s",
                      role, current, nxt, exc)
    # Email at most once per model per process: a course still pinned to a
    # retired model would otherwise re-alert every UNHEALTHY_TTL_SECONDS.
    if current not in _alerted_models:
        _alerted_models.add(current)
        asyncio.get_running_loop().run_in_executor(
            None, _notify_model_unavailable, current, nxt, exc)
    if nxt:
        agent_obj.model = nxt
    return nxt


def agent_type_for_agent_name(name: str) -> str:
    """Map an ADK agent name back to its agent_type (see agent._AGENT_CONFIGS)."""
    return {
        "instructor_assist_agent": "instructor",
        "ai_tutor_agent": "student",
        "ai_scoring_qa_agent": "scoring_qa",
        "ai_scoring_report_agent": "scoring_report",
        "ai_scoring_agent": "scoring",
    }.get(name, "student")


async def run_agent_and_get_response(current_session_id: str, user_id: str, content: types.Content, runner: Runner) -> str:
    """Helper to run the agent and aggregate the response text from the stream.

    Retries up to _MAX_RETRIES times with exponential backoff on
    429 / RESOURCE_EXHAUSTED errors from the Vertex AI backend.

    If the model is unavailable (retired / no access), switches the runner's
    agent to the next model in its role's fallback chain and retries. Raises
    ``model_registry.ModelUnavailableError`` when no candidate works.
    """
    async with _gemini_semaphore:
        attempt = 0
        tried_models: list[str] = []
        while True:
            model_used = getattr(getattr(runner, "agent", None), "model", None)
            try:
                response_stream = runner.run_async(
                    user_id=user_id,
                    session_id=current_session_id,
                    new_message=content,
                )

                text = ""
                async for event in response_stream:
                    if event.content and event.content.parts:
                        for part in event.content.parts:
                            if getattr(part, "thought", False) is True:
                                continue
                            text += part.text or ""
                    if event.is_final_response():
                        break

                return text
            except Exception as exc:
                if _is_resource_exhausted(exc) and attempt < _MAX_RETRIES:
                    delay = _BASE_DELAY * (2 ** attempt)  # 2, 4, 8, 16s
                    logging.warning(
                        "429 RESOURCE_EXHAUSTED on attempt %d/%d for session %s. "
                        "Retrying in %ds...",
                        attempt + 1, _MAX_RETRIES + 1, current_session_id, delay,
                    )
                    attempt += 1
                    await asyncio.sleep(delay)
                    continue
                if model_registry.is_model_unavailable(exc):
                    nxt = None
                    if len(tried_models) < _MAX_MODEL_SWITCHES:
                        nxt = _switch_runner_model(runner, model_used, exc, tried_models)
                    if nxt:
                        logging.warning("Retrying session %s with fallback model %s",
                                        current_session_id, nxt)
                        continue
                    raise model_registry.ModelUnavailableError(None, tried_models, exc) from exc
                raise


def public_error_message(exc: BaseException) -> str:
    """Translate an exception into a message safe to show to end users.

    Never includes raw provider errors (which can leak project IDs and are
    meaningless to students). Unexpected errors get a short reference ID
    that is logged alongside the full traceback for correlation.
    """
    if isinstance(exc, model_registry.ModelUnavailableError) or model_registry.is_model_unavailable(exc):
        return ("The AI tutor is temporarily unavailable because its AI model could not be reached. "
                "The platform administrator has been alerted. Please try again later.")
    if model_registry.is_resource_exhausted(exc):
        return "The AI service is busy right now. Please wait a minute and try again."
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "The AI service took too long to respond. Please try again."
    ref = uuid.uuid4().hex[:8]
    logging.error("Unhandled error ref=%s: %s", ref, exc, exc_info=exc)
    return f"An internal error occurred (ref {ref}). Please try again; if it persists, contact your instructor."


async def score_question(question: str, answer: str, rubric: str, runner: Runner, session_service: FirestoreSessionService, user_id: str, course_material: str = "") -> tuple[float, str]:
    '''
    Score a single question-answer with the rubric using the scoring agent.

    Args:
        question: The question asked
        answer: The student's answer
        rubric: The rubric to be used for grading
        runner: The runner with the scoring agent
        session_service: The session service for creating agent sessions
        user_id: The user ID of the student
        course_material: Optional relevant course material from RAG retrieval

    Returns:
        Tuple of (marks, response_text)
    '''

    try:
        # Create a new session to avoid any context carryover
        session_id = str(uuid.uuid4())
        await session_service.create_session(
            app_name=runner.app_name,
            user_id=user_id,
            session_id=session_id
        )

        question = "{The assignment question is:}" + truncate_text(question) + "."
        answer = "{The student's answer is: }" + truncate_text(answer) + "."
        rubric = "{The scoring rubric is:}" + truncate_text(rubric) + "."

        # Create the prompt content
        full_prompt = ""
        if course_material:
            full_prompt += "{Relevant course material:}" + truncate_text(course_material) + " "
        full_prompt += question + rubric + answer
        full_prompt = truncate_prompt(full_prompt)
        content = types.Content(
            role="user",
            parts=[types.Part.from_text(text=full_prompt)]
        )

        # Log the full prompt being sent to the scoring agent
        logging.debug(f"Sending prompt to scoring agent for user {user_id}:")
        logging.debug(f"Full prompt content: {full_prompt}")

        # Attempt to get the response using the current session ID
        response_text = await run_agent_and_get_response(session_id, user_id, content, runner)

    except Exception as e:
        logging.error(f"Error in score_question: {e}")
        status = 503 if isinstance(e, model_registry.ModelUnavailableError) else 500
        raise HTTPException(status_code=status, detail=f"Scoring failed: {public_error_message(e)}") from e

    if not response_text:
        raise HTTPException(status_code=500, detail="Agent failed to generate response")

    # Extract the marks from the response text
    marks = 0.0
    marks_pattern = r"total\s+marks\D+(\d+\.?\d*)"
    marks_match = re.search(marks_pattern, response_text, re.IGNORECASE)
    if marks_match:
        marks = float(marks_match.group(1))
    else:
        raise HTTPException(status_code=500, detail="Agent failed to extract marks")

    return marks, response_text

async def score_pdf_submission(
    problem_statement: str,
    rubric_text: str,
    sample_graded_response: str,
    gcs_uri: str,
    runner: Runner,
    session_service: FirestoreSessionService,
    user_id: str,
    course_material: str = "",
    student_contention: str = "",
    previous_grading: str = "",
    rubric_pdf_uri: str | None = None,
) -> tuple[float, str]:
    """Score a holistic PDF report using the scoring agent.

    The student's PDF is referenced by its GCS URI (Vertex AI accepts
    ``gs://`` URIs in multimodal Parts), so figures, tables, and plots are
    visible to the model without us needing to extract text. When
    ``rubric_pdf_uri`` is supplied, the rubric itself is attached as a
    second multimodal Part so the model also sees rubric figures / tables /
    worked examples.

    Args:
        problem_statement: Free-text problem statement (may be empty when
            the rubric PDF already contains it).
        rubric_text: Free-text rubric (may be empty when rubric_pdf_uri set).
        sample_graded_response: One-shot example of a graded response.
        gcs_uri: ``gs://...`` URI of the student's PDF report.
        runner: ADK Runner wrapping the scoring agent.
        session_service: Per-course session service (fresh session per call).
        user_id: ID we surface to the agent (the student's id).
        course_material: Optional RAG context.
        student_contention: Optional contention text from the student (regrade flow).
        previous_grading: Optional prior agent response (regrade flow).
        rubric_pdf_uri: Optional ``gs://`` URI of a rubric PDF.

    Returns:
        Tuple of (marks, response_text). Raises HTTPException(500) if the
        agent fails or no marks can be parsed.
    """
    try:
        session_id = str(uuid.uuid4())
        await session_service.create_session(
            app_name=runner.app_name,
            user_id=user_id,
            session_id=session_id,
        )

        # Build the textual prompt around the PDF Parts.
        pieces: list[str] = []
        if course_material:
            pieces.append("{Relevant course material:} " + truncate_text(course_material))
        if problem_statement:
            pieces.append("{The assignment problem statement is:} " + truncate_text(problem_statement))
        if rubric_pdf_uri:
            pieces.append(
                "{The scoring rubric (PDF) is attached. It contains the "
                "problem statement, scoring criteria, and may include a "
                "sample graded response.}"
            )
        if rubric_text:
            pieces.append("{The scoring rubric (text) is:} " + truncate_text(rubric_text))
        if sample_graded_response:
            pieces.append("{A sample graded response (for reference, not for re-grading):} "
                          + truncate_text(sample_graded_response))
        if previous_grading:
            pieces.append("{The agent's previous grading was:} " + truncate_text(previous_grading))
        if student_contention:
            pieces.append("{The student contends:} " + truncate_text(student_contention))
        pieces.append("{The student's submitted report (PDF) is attached.}")
        pieces.append(
            "Score the student's report against the rubric. Reason about the "
            "components in the rubric, justify deductions, and conclude with a "
            "line of the form: The total marks is <number>."
        )
        full_prompt = truncate_prompt(" ".join(pieces))

        parts = [types.Part.from_text(text=full_prompt)]
        if rubric_pdf_uri:
            parts.append(types.Part.from_uri(file_uri=rubric_pdf_uri, mime_type="application/pdf"))
        parts.append(types.Part.from_uri(file_uri=gcs_uri, mime_type="application/pdf"))
        content = types.Content(role="user", parts=parts)

        logging.debug(f"PDF scoring prompt for user {user_id}: {full_prompt[:500]}...")
        response_text = await run_agent_and_get_response(session_id, user_id, content, runner)

    except Exception as e:
        logging.error(f"Error in score_pdf_submission: {e}")
        status = 503 if isinstance(e, model_registry.ModelUnavailableError) else 500
        raise HTTPException(status_code=status, detail=f"PDF scoring failed: {public_error_message(e)}") from e

    if not response_text:
        raise HTTPException(status_code=500, detail="Scoring agent returned no response for PDF.")

    marks = 0.0
    marks_match = re.search(r"total\s+marks\D+(\d+\.?\d*)", response_text, re.IGNORECASE)
    if marks_match:
        marks = float(marks_match.group(1))
    else:
        raise HTTPException(status_code=500, detail="Could not extract total marks from PDF scoring response.")

    return marks, response_text


async def get_rubric_answers(rubric_cells:list) -> dict:
    '''
    Extract the rubric answers from the rubric notebook cells.

    Args:
        q_id: The question ID to find the rubric answer for
        rubric_cells: The list of cells from the rubric notebook
    Returns:
        The rubric answers as a dict with question num as key and answer content as value, or an empty dict if not found.
    '''
    answers = {}
    i=0
    while i < len(rubric_cells):
        content=''.join(rubric_cells[i]['source'])
        match = re.search(r"\*\*\s*Q(\d+)",content)
        if match: 
            #this is a question cell. All cells following this till next question cell or end are the answers
            qnum = int(match.group(1))
            for j in range(i+1, len(rubric_cells)):
                content=''.join(rubric_cells[j]['source'])
                qpat = r"\*\*\s*Q(\d+)"
                if re.search(qpat,content):
                    #this is the next question cell, so break
                    break
                else:
                    if qnum not in answers:
                        answers[qnum] = content
                    else:
                        answers[qnum] += content
            i = j
        else:
            i += 1
    return answers

async def evaluate(answer_json, rubric_json, runner: Runner, session_service: FirestoreSessionService, user_id: str) -> tuple[float, float, int, dict]:
    '''Evaluate the submitted notebook by grading all questions using the scoring agent.'''
    try:
        acells = answer_json['cells']
        rcells = rubric_json['cells']
        total_marks = 0.0
        max_marks = 0.0
        num_questions = 0

        qpattern = r"\*\*Q(\d+)\*\*\s*\((\d+\.?\d*)"

        # Extract the questions from the rubric cells and match with the answer cells
        i = 0
        questions = {}
        rubrics = {}
        graded = {}  # graders response and marks
        qmax_marks = {}
        while i < len(rcells):
            if rcells[i]['cell_type'] == 'markdown':
                # Check if it is a question cell
                qmatch = re.search(qpattern, ''.join(rcells[i].get('source', [])))
                if qmatch:
                    qnum = int(qmatch.group(1))
                    qmarks = float(qmatch.group(2))
                    qmax_marks[qnum] = qmarks
                    max_marks += qmarks
                    num_questions += 1
                    questions[qnum] = ''.join(rcells[i].get('source', []))
                    logging.debug(f"Cell {i} qnum={qnum} with max marks {qmarks}")
                    i += 1
                    # Next cell should be the rubric cell
                    if i < len(rcells):
                        rubrics[qnum] = ''.join(rcells[i].get('source', []))
                    else:
                        raise Exception(f"Rubric cell missing after question {qnum}")

            i += 1
        logging.info(f"Extracted {num_questions} questions from rubric notebook with total marks {max_marks}. Now grading answers.")
        i = 0
        while i < len(acells):
            logging.debug(f"Checking cell [{i}] of type {acells[i]['cell_type']}")
            if acells[i]['cell_type'] == 'markdown':
                # Check if it is a question cell
                qmatch = re.search(r"\*\*Q(\d+)\*\*", ''.join(acells[i].get('source', [])))
                if qmatch:
                    qnum = int(qmatch.group(1))
                    i += 1
                    if i < len(acells) and acells[i]['cell_type'] == 'markdown':
                        answer = ''.join(acells[i].get('source', []))
                    else:
                        answer = "No answer provided."
                    logging.debug(f"scoring question {qnum} for user {user_id}")
                    logging.debug(f"Question: {questions[qnum]}")
                    marks, response_text = await score_question(questions[qnum], answer, rubrics[qnum], runner, session_service, user_id)
                    total_marks += marks
                    graded[qnum] = {'marks': marks, 'response': response_text}
                    logging.debug(f"response:{response_text}")
                    logging.info(f"Graded question {qnum}: awarded {marks}/{qmax_marks[qnum]} marks.")
                    if marks > qmax_marks[qnum]:
                        logging.error(f"Error: Awarded marks {marks} exceeds maximum {qmax_marks[qnum]} for question {qnum}.")
            i += 1
        return total_marks, max_marks, num_questions, graded

    except Exception as e:
        print(f"Error during evaluation: {e}", file=sys.stderr)
        traceback.print_exc()

async def get_rubric(rubric_link: str, service_account_info: dict) -> dict:
    '''
    Load the rubric notebook from Google Drive using the service account.

    Args:
        rubric_link: The shareable link to the rubric notebook
        service_account_info: The service account credentials
    '''
    from drive_utils import load_notebook_from_google_drive_sa, extract_file_id_from_share_link
    file_id = extract_file_id_from_share_link(rubric_link)
    if not file_id:
        raise HTTPException(status_code=400, detail="Invalid rubric link provided.")
    rubric_notebook = await asyncio.to_thread(
                load_notebook_from_google_drive_sa, service_account_info, rubric_link)

    if not rubric_notebook:
        raise HTTPException(status_code=500, detail="Failed to load rubric notebook from Google Drive.")
    try:    
        import nbformat
        rubric_notebook = nbformat.reads(rubric_notebook, as_version=4)
        return rubric_notebook
    except Exception as e:
        logging.error(f"Error parsing rubric notebook content: {e}")
        raise HTTPException(status_code=500, detail="Failed to parse rubric notebook content.")
