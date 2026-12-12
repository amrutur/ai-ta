// Grade review and regrades (phase 8b): staff change a question's marks beside
// the AI grade, rerun the grader on one answer, see the history, and answer
// regrade requests; students ask for a regrade of a released question; the
// course's regrade queue.
import { api, apiStream } from './api.js';
import { badge, h, link } from './dom.js';
import { markdown } from './markdown.js';
import { actionButton, field, fmt, statusLine, table } from './ui.js';

const enc = encodeURIComponent;
const prose = (text) => h('div', { class: 'prose' }, markdown(text));
const marks = (got, max) => `${fmt.int(got)} / ${fmt.int(max)}`;
const when = (s) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');
const aBase = (ch, aid) => `/courses/${enc(ch)}/assignments/${enc(aid)}`;
const subPath = (ch, aid, student) => `/console/courses/${enc(ch)}/assignments/${enc(aid)}/submissions/${enc(student)}`;

export const REQUEST = { open: ['Waiting', 'pending'], accepted: ['Accepted', 'ok'], declined: ['Declined', ''] };
/** Submissions course staff made to try an assignment: graded, but never
 * released, accepted in bulk, sent to the LMS or counted with the students'. */
export function staffBadge(s) {
  return s.staff_test
    ? h('div', {}, h('span', { class: 'badge pending', title: 'Made by course staff to try the assignment. It is never released or counted.' }, 'Staff test'))
    : null;
}
export function staffNote(s) {
  return s.staff_test
    ? h('p', { class: 'notice' }, 'A staff test: course staff made this submission to try the assignment. It can be graded and marked, but it is never released, sent to the LMS or counted with the students.')
    : null;
}
export const staffTests = (tests) => (tests.length ? ` · ${tests.length} staff test${tests.length === 1 ? '' : 's'}, not counted` : '');

export const REVIEW = { ai: ['AI grade', 'pending'], reviewed: ['Reviewed', 'ok'], changed: ['Changed by staff', 'ok'] };
const SOURCE = { staff: 'Changed by hand', regrade_request: 'Regrade request', undo: 'Back to the AI grade', ai_replaced: 'AI grade replaced the change' };

// ------------------------------------------------------------------ staff: one question

/**
 * Staff tools under one question of a graded submission: the AI's own result
 * when it was changed, a form to change marks and feedback, undo, and
 * "Regrade this answer" with the AI grader.
 */
export function questionReview(ctx, ch, aid, s, qid, { aiGraded = true } = {}) {
  const gq = s.grade && s.grade.questions[qid];
  if (!gq) return null;
  const base = aBase(ch, aid);
  const status = statusLine();
  const m = field(`Marks (out of ${fmt.int(gq.max)})`, { type: 'number', min: 0, max: gq.max, step: 'any', value: gq.marks });
  const fb = field('Feedback to the student', { tag: 'textarea', rows: 5, value: gq.feedback || '' });
  const why = field('Reason (staff only)', { maxlength: 2000 }, 'Kept in the history, not shown to the student.');
  const save = async () => {
    if (m.input.value === '') throw new Error('Give the marks.');
    const r = await api(`${base}/submissions/${enc(s.student)}/grade/questions/${enc(qid)}`, { method: 'PUT',
      body: { marks: Number(m.input.value), feedback: fb.input.value, reason: why.input.value.trim() } });
    ctx.refresh(`Question ${qid}: ${marks(r.grade.questions[qid].marks, gq.max)}. Total ${marks(r.grade.total, r.grade.max)}.`
      + (s.grade.released ? ' Students see it after the next release.' : ''));
  };
  const undo = async () => {
    await api(`${base}/submissions/${enc(s.student)}/grade/questions/${enc(qid)}`, { method: 'DELETE' });
    ctx.refresh(`Question ${qid} is back to the AI grade.`);
  };
  const rerun = async () => {
    let done = null;
    await apiStream(`${base}/grade`, { students: [s.student], questions: [qid] }, (ev) => { if (ev.type === 'done') done = ev; });
    const g = done && done.graded[0];
    if (!g) throw new Error('The answer could not be regraded.');
    ctx.refresh(g.errors.includes(qid) ? `The AI grader failed on ${qid}; try again or set the marks by hand.`
      : `Question ${qid} regraded by the AI${gq.override ? '; the change by staff is kept' : ''}.`);
  };
  const o = gq.override;
  return h('div', { class: 'review', 'data-review-question': qid },
    o && h('p', { class: 'muted small' }, badge('Changed', 'ok'), ` by ${o.by}, ${when(o.at)}`, o.reason ? `: ${o.reason}` : '', '. ',
      gq.ai ? `The AI grader gave ${marks(gq.ai.marks, gq.max)}.` : ''),
    o && gq.ai && gq.ai.feedback && h('details', {}, h('summary', {}, "The AI grader's feedback"), prose(gq.ai.feedback)),
    h('details', { class: 'change' }, h('summary', {}, 'Change the marks'),
      h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, m.el, fb.el, why.el,
        h('div', { class: 'actions' }, actionButton('Save', save, { kind: 'primary', status })))),
    h('div', { class: 'actions' },
      aiGraded && o && actionButton('Back to the AI grade', undo, { confirm: `Drop your change to ${qid}?`, status }),
      aiGraded && actionButton('Regrade this answer', rerun, { status, title: 'Grade this answer again with the AI grader' })),
    status);
}

/** Regrade requests on one question, with accept / decline forms for open ones. */
export function staffRequests(ctx, c, s, qid) {
  const reqs = (s.regrade_requests || []).filter((r) => r.question_id === qid);
  if (!reqs.length) return null;
  const instructor = c.your_role === 'instructor';
  return reqs.map((r) => {
    const head = h('div', { class: 'muted small' }, badge(...REQUEST[r.status]), ` Regrade request, ${when(r.requested_at)}`,
      r.marks_before !== undefined && r.marks_before !== null ? ` (marks then: ${marks(r.marks_before, r.max)})` : '');
    const box = h('section', { class: 'box regrade', 'data-request': r.id, id: `request-${r.id}` }, head, h('p', { class: 'pre-wrap' }, r.reason));
    if (r.status !== 'open') {
      box.append(h('p', { class: 'muted small' }, `${r.status === 'accepted' ? `Accepted: ${marks(r.marks_after, r.max)}` : 'Declined'} by ${r.decided_by}, ${when(r.decided_at)}.`),
        r.note ? h('div', { class: 'feedback' }, h('div', { class: 'muted small' }, 'Note to the student'), h('p', { class: 'pre-wrap' }, r.note)) : null);
      return box;
    }
    const status = statusLine();
    const gq = s.grade.questions[qid] || {};
    const m = field(`New marks (out of ${fmt.int(r.max)})`, { type: 'number', min: 0, max: r.max, step: 'any', value: gq.marks });
    const fb = field('New feedback (leave as it is to keep it)', { tag: 'textarea', rows: 4, value: gq.feedback || '' });
    const note = field('Note to the student', { tag: 'textarea', rows: 3, maxlength: 2000 });
    const rel = h('input', { type: 'checkbox', checked: true });
    const decide = (decision) => async () => {
      const body = { decision, note: note.input.value };
      if (decision === 'accept') {
        if (m.input.value === '') throw new Error('Give the new marks.');
        body.marks = Number(m.input.value);
        if (fb.input.value !== (gq.feedback || '')) body.feedback = fb.input.value;
        body.release = instructor && rel.checked;
      }
      const out = await api(`/courses/${enc(c.course_handle)}/regrade-requests/${enc(r.id)}`, { method: 'POST', body });
      const lms = out.lms ? (out.lms.error ? ` The LMS did not take it: ${out.lms.error}` : ' Sent to the LMS.') : '';
      ctx.refresh(decision === 'accept'
        ? `Accepted: ${marks(body.marks, r.max)}.${body.release ? ` Released to the student.${lms}` : ' The student sees the new marks after the next release.'}`
        : 'Declined. The student sees your note.');
    };
    box.append(h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, m.el, fb.el, note.el,
      instructor && h('label', { class: 'check' }, rel, ' Release the new grade to the student now'),
      h('div', { class: 'actions' },
        actionButton('Accept', decide('accept'), { kind: 'primary', status }),
        actionButton('Decline', decide('decline'), { status }))), status);
    return box;
  });
}

/** The submission's grade history. */
export function historyTable(audit) {
  return [h('h2', {}, 'History'),
    table([
      { label: 'When', cell: (x) => when(x.at) },
      { label: 'Who', cell: (x) => x.by },
      { label: 'Question', cell: (x) => x.question_id },
      { label: 'Marks', cell: (x) => `${fmt.int(x.old.marks)} → ${fmt.int(x.new.marks)}`, cls: 'num' },
      { label: 'What', cell: (x) => [SOURCE[x.source] || x.source, x.reason ? h('div', { class: 'muted small' }, x.reason) : null] },
    ], audit || [], { empty: 'No changes to the AI grade.', rowAttrs: () => ({ 'data-audit': '' }) })];
}

// ------------------------------------------------------------------ students

/**
 * Under a released question on the student's page: earlier requests with
 * their answers, and "Ask for a regrade" when one is still allowed.
 */
export function studentRequests(ctx, ch, aid, mine, qid) {
  const g = mine && mine.grade;
  if (!g || !g.questions[qid]) return null;
  const reqs = (mine.regrade_requests || []).filter((r) => r.question_id === qid);
  const limit = mine.regrade_limit || 0;
  const waiting = reqs.some((r) => r.status === 'open');
  const out = reqs.map((r) => h('div', { class: 'regrade', 'data-my-request': r.status },
    h('div', { class: 'muted small' }, badge(...REQUEST[r.status]), ` You asked for a regrade on ${when(r.requested_at)}.`),
    r.status === 'accepted' && h('p', {}, `New marks: ${marks(r.marks_after, r.max)}`,
      g.questions[qid].marks !== r.marks_after ? ' (shown here once the instructor releases them).' : '.'),
    r.note && h('div', { class: 'feedback' }, h('div', { class: 'muted small' }, 'Answer'), h('p', { class: 'pre-wrap' }, r.note))));
  if (!waiting && reqs.length < limit) {
    const status = statusLine();
    const why = field('Why should the mark change?', { tag: 'textarea', rows: 3, maxlength: 2000 },
      'Point to what the grading missed. Staff read it with your answer.');
    const send = async () => {
      await api(`${aBase(ch, aid)}/regrade-requests`, { method: 'POST', body: { question_id: qid, reason: why.input.value } });
      ctx.refresh('Your regrade request is sent. The answer appears here.');
    };
    out.push(h('details', { class: 'ask-regrade' }, h('summary', {}, 'Ask for a regrade'),
      h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, why.el,
        h('p', { class: 'muted small' }, limit === 1 ? 'You can ask once per question.' : `You can ask ${limit} times per question.`),
        h('div', { class: 'actions' }, actionButton('Send the request', send, { kind: 'primary', status }))), status));
  }
  return out;
}

// ------------------------------------------------------------------ the course queue

export async function regradeQueue(ctx, c) {
  const ch = c.course_handle;
  const showAll = new URLSearchParams(window.location.search).get('show') === 'all';
  const { requests } = await api(`/courses/${enc(ch)}/regrade-requests?status=${showAll ? 'all' : 'open'}`);
  return [
    h('p', {}, showAll ? `${requests.length} regrade request${requests.length === 1 ? '' : 's'} in all. `
      : `${requests.length} waiting for an answer. `,
    link(`/console/courses/${enc(ch)}/regrades${showAll ? '' : '?show=all'}`, showAll ? 'Show only waiting ones' : 'Show answered ones too')),
    table([
      { label: 'Student', cell: (r) => link(`${subPath(ch, r.assignment_id, r.student)}#request-${r.id}`, r.student) },
      { label: 'Assignment', cell: (r) => r.assignment_id },
      { label: 'Question', cell: (r) => r.question_id },
      { label: 'Asked', cell: (r) => when(r.requested_at) },
      { label: 'Reason', cell: (r) => h('span', { class: 'clip' }, r.reason) },
      { label: 'Status', cell: (r) => badge(...REQUEST[r.status]) },
    ], requests, { empty: showAll ? 'No regrade requests yet.' : 'No regrade requests are waiting.', rowAttrs: (r) => ({ 'data-request': r.id }) }),
  ];
}
