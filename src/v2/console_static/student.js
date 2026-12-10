// Student pages (console step 5): the course's assignments with the student's
// own work, one assignment (get the notebook, connect it, the questions, the
// grade and feedback once released, the tutor conversations), and joining a
// course from a pasted link.
import { api } from './api.js';
import { badge, h, link } from './dom.js';
import { markdown } from './markdown.js';
import { studentProject } from './project.js';
import { studentRequests } from './regrades.js';
import { kindBadge, lateBadge, lateText, when } from './schedule.js';
import { actionButton, field, fmt, statusLine, table } from './ui.js';

const enc = encodeURIComponent;
const coursePath = (ch) => `/console/courses/${enc(ch)}`;
const assignmentPath = (ch, aid) => `${coursePath(ch)}/assignments/${enc(aid)}`;
const COLAB = 'https://colab.research.google.com/';

const marks = (got, max) => `${fmt.int(got)} / ${fmt.int(max)}`;
const prose = (text) => h('div', { class: 'prose' }, markdown(text));

/** "Not submitted", "Submitted", or the released grade. */
function workCell(a) {
  const s = a.my_submission;
  if (!s) {
    const overdue = a.my_due_at && new Date(a.my_due_at) < new Date() && a.status !== 'closed';
    return overdue ? badge('Past due', 'bad') : h('span', { class: 'muted' }, 'Not submitted');
  }
  if (s.grade) return h('strong', {}, marks(s.grade.total, s.grade.max));
  return [badge('Submitted', 'ok'), s.attempt > 1 ? h('span', { class: 'muted small' }, ` attempt ${s.attempt}`) : null,
    s.late ? [' ', lateBadge(s.late)] : null];
}

function statusCell(a) {
  if (a.status === 'closed') return badge('Closed');
  if (!a.is_open) return badge(`Opens ${when(a.open_at)}`, 'pending');
  return badge('Open', 'ok');
}

/** The assignments table on a student's course page. */
export async function myAssignments(ch) {
  const { assignments } = await api(`/courses/${enc(ch)}/assignments`);
  return table([
    { label: 'Assignment', cell: (a) => link(assignmentPath(ch, a.assignment_id), a.title || a.assignment_id) },
    { label: 'Kind', cell: kindBadge },
    { label: 'Status', cell: statusCell },
    { label: 'Due', cell: (a) => (a.my_due_at ? when(a.my_due_at) : '—') },
    { label: 'Your work', cell: workCell },
  ], assignments, { empty: 'No assignments yet.', rowAttrs: (a) => ({ 'data-assignment': a.assignment_id }) });
}

/** A one-time key that signs a notebook in as this person. */
export function connectBox() {
  const status = statusLine();
  const out = h('div', { class: 'connect-key' });
  const get = async () => {
    const r = await api('/me/connect-key', { method: 'POST' });
    const mins = Math.max(1, Math.round(r.expires_in / 60));
    const copy = h('button', { type: 'button', onclick: async (e) => {
      try { await navigator.clipboard.writeText(r.key); e.target.textContent = 'Copied'; } catch { e.target.textContent = 'Select and copy the key'; }
    } }, 'Copy');
    out.replaceChildren(
      h('div', { class: 'inline-form' }, h('code', { class: 'copyable', 'data-key': '' }, r.key), copy),
      h('p', { class: 'muted small' }, `Paste it into the AI-TA panel's sign-in. It works once, within ${mins} minute${mins === 1 ? '' : 's'}; get another one if it runs out.`));
  };
  out.append(actionButton('Get a connect key', get, { kind: 'primary', status }), status);
  return out;
}

// ------------------------------------------------------------------ one assignment

export async function studentAssignment(ctx, c, aid) {
  const ch = c.course_handle;
  const base = `/courses/${enc(ch)}/assignments/${enc(aid)}`;
  const list = await api(`/courses/${enc(ch)}/assignments`);
  const row = list.assignments.find((x) => x.assignment_id === aid);
  if (!row) return null;
  ctx.setCrumbs([[c.course_name, coursePath(ch)], [row.title || aid, null]]);
  const head = (...badges) => [h('h1', {}, row.title || aid, ' ', kindBadge(row), ' ', ...badges)];
  if (!row.is_open) {
    return [head(badge('Not open yet', 'pending')),
      h('div', { class: 'notice' }, h('p', {}, `This assignment opens on ${when(row.open_at)}.`))];
  }
  const [a, { threads }] = await Promise.all([api(base), api(`${base}/threads`)]);
  if (a.kind === 'project') {
    return [head(a.status === 'closed' ? badge('Closed') : badge('Open', 'ok')), await studentProject(ctx, c, row, a, threads)];
  }
  const mine = row.my_submission && row.my_submission.grade
    ? await api(`${base}/submissions/me`) : row.my_submission;   // with the regrade requests
  const closed = a.status === 'closed';
  const g = mine && mine.grade;
  const due = a.my_due_at;
  const extended = due && a.due_at && due !== a.due_at;

  const facts = [];
  if (!a.graded) facts.push('Practice: it is not graded.');
  if (due) facts.push(`Due ${when(due)}${extended ? ' (your extension)' : ''}. ${lateText(a.late_policy)}`);
  const work = mine
    ? h('p', { 'data-work': '' }, `Submitted ${when(mine.submitted_at)}`, mine.attempt > 1 ? ` (attempt ${mine.attempt})` : '', '. ',
      mine.late ? [lateBadge(mine.late), ' '] : null,
      g ? h('strong', {}, `Grade: ${marks(g.total, g.max)}.`)
        : a.graded ? 'Your grade appears here when the instructor releases it.' : '',
      g && g.late_penalty_percent ? ` That is ${marks(g.raw_total, g.max)} less the ${g.late_penalty_percent}% late penalty.` : '')
    : h('p', { 'data-work': '' }, closed ? 'You did not submit this assignment.' : 'Not submitted yet. Submit from the AI-TA panel in your notebook.');

  const used = threads.filter((t) => t.turn_count > 0);
  return [
    head(closed ? badge('Closed') : badge('Open', 'ok')),
    h('p', { class: 'muted' }, `${a.num_questions} question${a.num_questions === 1 ? '' : 's'} · ${fmt.int(a.total_points)} points`),
    facts.length ? h('p', { 'data-dates': '' }, facts.join(' ')) : null,
    !a.tutor && h('div', { class: 'notice', 'data-tutor-off': '' }, h('p', {},
      `The AI-TA tutor is off for this ${a.kind === 'quiz' ? 'quiz' : 'assignment'}: work on it on your own. You still submit from the AI-TA panel.`)),
    h('h2', {}, 'Your work'),
    work,
    closed && h('p', { class: 'muted' }, 'This assignment is closed: you can no longer submit. ',
      h('a', { href: `/v2${base}/notebook`, download: `${aid}.ipynb` }, 'Download the notebook'), ' to look back at it.'),

    !closed && [
      h('h2', {}, 'Work on it'),
      h('ol', { class: 'steps' },
        h('li', {}, h('strong', {}, 'Get the notebook. '),
          h('a', { class: 'button primary', href: `/v2${base}/notebook`, download: `${aid}.ipynb` }, 'Download the notebook')),
        h('li', {}, h('strong', {}, 'Open it. '),
          'In JupyterLab, open the file; the AI-TA side panel follows the question you are on. In ',
          h('a', { href: COLAB, target: '_blank', rel: 'noopener noreferrer' }, 'Colab'),
          ', choose ', h('em', {}, 'Upload'), ' and pick the file, then run this in a cell:',
          h('pre', {}, '%pip install aita-client\nimport aita\naita.panel()')),
        h('li', {}, h('strong', {}, 'Sign in from the panel. '),
          'Press ', h('em', {}, 'Sign in'), ' and approve the link, or paste a connect key:', connectBox())),
    ],

    h('h2', {}, g ? 'Questions and feedback' : 'Questions'),
    a.preamble && prose(a.preamble),
    a.questions.map((q) => {
      const gq = g && g.questions[q.id];
      return h('section', { class: 'box question', 'data-question': q.id },
        h('h3', {}, q.id, ' · ', gq ? marks(gq.marks, gq.max) : `${fmt.int(q.points)} point${q.points === 1 ? '' : 's'}`),
        q.context && prose(q.context),
        prose(q.prompt || ''),
        gq && gq.feedback && h('div', { class: 'feedback' }, h('div', { class: 'muted small' }, 'Feedback'), prose(gq.feedback)),
        gq && studentRequests(ctx, ch, aid, mine, q.id));
    }),

    (a.tutor || used.length > 0) && [
      h('h2', {}, 'Your conversations with the tutor'),
      table([
        { label: 'Question', cell: (t) => link(`${coursePath(ch)}/threads/${enc(t.thread_id)}`, t.question_id || 'General') },
        { label: 'Messages', cell: (t) => t.turn_count, cls: 'num' },
        { label: 'Last', cell: (t) => when(t.last_turn_at) },
      ], used, { empty: 'None yet. Ask the tutor from the panel in your notebook.' })],
  ];
}

// ------------------------------------------------------------------ join by link

/** The code from a pasted join link (or the bare code). */
export function joinCode(text) {
  const s = String(text || '').trim();
  const m = s.match(/\/join\/([^/?#\s]+)/);
  if (m) return decodeURIComponent(m[1]);
  return /^[A-Za-z0-9_-]{6,}$/.test(s) ? s : null;
}

export function joinForm(ctx) {
  const status = statusLine();
  const input = field('Join a course', { placeholder: 'Paste the join link from your instructor', autocomplete: 'off' });
  const go = async () => {
    const code = joinCode(input.input.value);
    if (!code) throw new Error('That is not a join link. It looks like …/console/join/abc123.');
    ctx.navigate(`/console/join/${enc(code)}`);
  };
  input.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); go().catch((err) => status.show(err.message, 'error')); } });
  return [h('form', { class: 'inline-form', onsubmit: (e) => e.preventDefault() }, input.el,
    actionButton('Continue', go, { status })), status];
}
