// Project assignments (ARCHITECTURE §9.5): the instructor's brief-and-parts form,
// the staff submissions list with AI review drafts, marking one submission part by
// part, the student's project page with its submit form, and asking the tutor
// from the console.
import { api, apiForm, apiStream } from './api.js';
import { badge, h, link } from './dom.js';
import { markdown } from './markdown.js';
import { staffBadge, staffTests, studentRequests } from './regrades.js';
import { lateBadge, lateText, when } from './schedule.js';
import { actionButton, field, fmt, statusLine, table } from './ui.js';

const enc = encodeURIComponent;
const coursePath = (ch) => `/console/courses/${enc(ch)}`;
const apiBase = (ch, aid) => `/courses/${enc(ch)}/assignments/${enc(aid)}`;
const prose = (text) => h('div', { class: 'prose' }, markdown(text || ''));
const marks = (got, max) => `${fmt.int(got)} / ${fmt.int(max)}`;
const size = (b) => (b >= 1048576 ? `${(b / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1024))} KB`);
const pts = (n) => `${fmt.int(n)} point${Number(n) === 1 ? '' : 's'}`;

export const DEFAULT_PARTS = [
  { id: 'code', title: 'Code and results', points: 50, guidance: 'The code runs from the README and produces the results in the outputs directory.' },
  { id: 'writeup', title: 'Write-up', points: 50, guidance: 'Method, results with figures, and a discussion of what works and what does not.' },
];

function slug(s, taken) {
  const base = String(s || 'part').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 30) || 'part';
  let id = base;
  for (let i = 2; taken.has(id); i += 1) id = `${base}-${i}`;
  taken.add(id);
  return id;
}

/** Repository, commit, outputs and write-up links of a submission. */
export function projectLinks(ch, aid, who, p) {
  const r = p.repo;
  const tree = `${r.url}/tree/${r.commit}`;
  return h('ul', { class: 'plain', 'data-project-links': '' },
    h('li', {}, 'Repository: ', h('a', { href: tree, target: '_blank', rel: 'noopener noreferrer' }, `${r.owner}/${r.name}`),
      ` at ${r.commit.slice(0, 7)}`, r.ref ? ` (${r.ref})` : '', ` · ${r.files} files`),
    h('li', {}, 'Outputs: ', h('a', { href: `${tree}/${r.outputs_dir}`, target: '_blank', rel: 'noopener noreferrer' }, `${r.outputs_dir}/`),
      ` · ${r.outputs} file${r.outputs === 1 ? '' : 's'}`),
    h('li', {}, 'Write-up: ', h('a', { href: `/v2${apiBase(ch, aid)}/submissions/${enc(who)}/writeup`, target: '_blank', rel: 'noopener' }, p.writeup.name || 'writeup.pdf'),
      ` · ${size(p.writeup.size)}`));
}

// ------------------------------------------------------------------ the instructor's form

/** Create a project (a = null) or edit its brief and parts. */
export function projectForm(ctx, ch, a) {
  const status = statusLine();
  const aid = a ? null : field('Assignment id', { maxlength: 100, pattern: '[A-Za-z0-9][A-Za-z0-9_.\\-]*', placeholder: 'project' },
    'Letters, digits, "_", "-" and ".".');
  const title = field('Title', { maxlength: 200, value: a ? a.title : '', placeholder: 'Final project' });
  const brief = field('Brief', { tag: 'textarea', rows: 8, value: a ? a.assignment.preamble : '' },
    'What students build and hand in (Markdown). Students and the tutor see it.');
  const rowsEl = h('div', { class: 'parts-editor' });
  const rows = [];
  const total = h('p', { class: 'muted', 'data-total': '' });
  const updateTotal = () => {
    const sum = rows.reduce((s, r) => s + (Number(r.points.input.value) || 0), 0);
    total.textContent = `Total: ${pts(sum)}. Students hand in a PDF write-up and a GitHub repository with an outputs directory.`;
  };
  const addRow = (p = { id: '', title: '', points: 10, guidance: '' }) => {
    const r = {
      id: p.id,
      title: field('Part', { maxlength: 200, value: p.title, placeholder: 'e.g. Code and results' }),
      points: field('Points', { type: 'number', min: 0, step: 'any', value: p.points }),
      guidance: field('What you look for', { tag: 'textarea', rows: 2, value: p.guidance || '' }),
    };
    r.points.input.addEventListener('input', updateTotal);
    r.el = h('fieldset', { class: 'box part-row', 'data-part-row': '' }, r.title.el, r.points.el, r.guidance.el,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => {
        if (rows.length === 1) return;
        rows.splice(rows.indexOf(r), 1);
        r.el.remove();
        updateTotal();
      } }, 'Remove part')));
    rows.push(r);
    rowsEl.append(r.el);
    updateTotal();
  };
  ((a && a.parts) || DEFAULT_PARTS).forEach(addRow);
  const publish = h('input', { type: 'checkbox', id: 'project-publish' });

  const save = async () => {
    const id = a ? a.assignment_id : aid.input.value;
    if (!id || (!a && !aid.input.checkValidity())) throw new Error('Enter a valid assignment id.');
    if (!title.input.value.trim()) throw new Error('Give the project a title.');
    const taken = new Set(rows.filter((r) => r.id).map((r) => r.id));
    const parts = rows.map((r) => ({
      id: r.id || slug(r.title.input.value, taken), title: r.title.input.value.trim(),
      points: Number(r.points.input.value), guidance: r.guidance.input.value.trim(),
    }));
    if (parts.some((p) => !p.title || !(p.points > 0))) throw new Error('Each part needs a name and points above 0.');
    const r = await api(`${apiBase(ch, id)}/project`, { method: 'PUT', body: {
      title: title.input.value.trim(), brief: brief.input.value, parts, publish: !a && publish.checked } });
    if (a) ctx.refresh(`Saved (version ${r.version}, ${pts(r.total_points)}).`);
    else ctx.navigate(`${coursePath(ch)}/assignments/${enc(id)}/project`);
  };
  return h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault(), 'data-project-form': '' },
    status, aid && aid.el, title.el, brief.el,
    h('h3', {}, 'Parts it is marked on'),
    h('p', { class: 'muted' }, 'No rubric is needed: staff give marks per part. The AI drafts review comments per part to help, but never marks.'),
    rowsEl, h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => addRow() }, 'Add a part')),
    total,
    !a && h('label', { class: 'check' }, publish, ' Publish now (otherwise it stays a draft that only staff see)'),
    h('div', { class: 'actions' }, actionButton(a ? 'Save' : 'Create the project', save, { kind: 'primary', status })));
}

/** The staff "Project" tab: the brief and parts, and the form to change them. */
export function projectTab(ctx, c, a) {
  const instructor = c.your_role === 'instructor';
  return [
    prose(a.assignment.preamble),
    partsList(a.parts),
    instructor && [h('h2', {}, 'Change the brief or parts'), projectForm(ctx, c.course_handle, a)],
  ];
}

function partsList(parts, grade, extra = () => null) {
  return parts.map((p) => {
    const g = grade && grade.questions[p.id];
    return h('section', { class: 'box question', 'data-part': p.id },
      h('h3', {}, p.title, ' · ', g ? marks(g.marks, g.max) : pts(p.points)),
      p.guidance && prose(p.guidance),
      g && g.feedback && h('div', { class: 'feedback' }, h('div', { class: 'muted small' }, 'Feedback'), prose(g.feedback)),
      g && extra(p.id));
  });
}

// ------------------------------------------------------------------ staff: submissions and marking

const REVIEW = { current: ['Drafted', 'ok'], old: ['For an older attempt', 'pending'], error: ['Failed', 'bad'] };

export async function projectSubmissions(ctx, c, a, { submissions, tests = [], students, names }) {
  const ch = c.course_handle;
  const aid = a.assignment_id;
  const instructor = c.your_role === 'instructor';
  const base = apiBase(ch, aid);
  const graded = submissions.filter((s) => s.total !== undefined);
  const released = graded.filter((s) => s.released);
  const toRelease = graded.filter((s) => !s.released || s.changed_since_release);
  const waiting = submissions.reduce((n, s) => n + (s.open_regrades || 0), 0);
  const status = statusLine();
  const log = h('pre', { class: 'log', hidden: true, 'aria-live': 'polite' });
  const rows = [...submissions, ...tests];
  const toReview = rows.filter((s) => s.review !== 'current').length;
  const review = (regrade) => async () => {
    log.hidden = false;
    log.textContent = '';
    let done = null;
    await apiStream(`${base}/reviews`, { regrade }, (ev) => {
      if (ev.type === 'progress') log.textContent += `${ev.message}\n`;
      if (ev.type === 'done') done = ev;
    });
    const n = done ? done.reviewed.length : 0;
    const errs = done ? done.reviewed.filter((r) => r.error).length : 0;
    ctx.refresh(`AI reviews drafted for ${n} submission${n === 1 ? '' : 's'}${errs ? `, ${errs} failed` : ''}. Open each one to give marks.`);
  };
  const release = (on) => async () => {
    const r = await api(`${base}/grades/release`, { method: 'POST', body: { release: on } });
    const n = (r.released || r.withdrawn || []).length;
    const lms = r.lms ? (r.lms.error ? ` The LMS did not take them: ${r.lms.error}` : ' Sent to the LMS.') : '';
    ctx.refresh(on ? `${n} grades released to students.${lms}` : `${n} grades withdrawn.${lms}`);
  };
  const repoCount = {};
  rows.forEach((s) => { const k = String(s.repo || '').toLowerCase(); repoCount[k] = (repoCount[k] || 0) + 1; });
  const shared = (s) => repoCount[String(s.repo || '').toLowerCase()] > 1;
  const subPath = (s) => `${coursePath(ch)}/assignments/${enc(aid)}/submissions/${enc(s.student)}`;
  return [
    h('p', {}, `${submissions.length} of ${students.length} student${students.length === 1 ? '' : 's'} submitted · ${graded.length} marked · ${released.length} released${staffTests(tests)}`,
      waiting ? [' · ', link(`${coursePath(ch)}/regrades`, `${waiting} regrade request${waiting === 1 ? '' : 's'} waiting`)] : ''),
    h('p', { class: 'muted' }, 'Projects are marked by staff, part by part. The AI can draft review comments for each part first; it does not give marks.'),
    status,
    h('div', { class: 'actions' },
      rows.length > 0 && actionButton(toReview ? `Draft AI reviews for ${toReview}` : 'Draft AI reviews', review(false), { kind: 'primary', status }),
      rows.length > toReview && actionButton('Redraft all', review(true), { confirm: `Draft all ${rows.length} reviews again?`, status }),
      instructor && toRelease.length > 0 && actionButton('Release grades', release(true),
        { kind: 'primary', confirm: `Show ${toRelease.length} grade${toRelease.length === 1 ? '' : 's'} to students?`, status }),
      instructor && released.length > 0 && actionButton('Withdraw grades', release(false), { confirm: 'Hide the released grades from students?', status })),
    log,
    table([
      { label: 'Student', cell: (s) => [link(subPath(s), names[s.student] || s.student), names[s.student] && h('div', { class: 'muted small' }, s.student), staffBadge(s)] },
      { label: 'Attempt', cell: (s) => s.attempt, cls: 'num' },
      { label: 'Submitted', cell: (s) => [when(s.submitted_at), s.late && h('div', {}, lateBadge(s.late))] },
      { label: 'Repository', cell: (s) => [s.repo, shared(s) && h('div', {}, badge('Also submitted by another student', 'bad'))] },
      { label: 'AI review', cell: (s) => (s.review ? badge(...REVIEW[s.review]) : '—') },
      { label: 'Marks', cell: (s) => (s.total === undefined ? link(subPath(s), 'Mark') : marks(s.total, s.max)), cls: 'num' },
      { label: 'Released', cell: (s) => [s.total === undefined ? '' : s.staff_test ? h('span', { class: 'muted small' }, 'Never released') : s.changed_since_release ? badge('Changed since release', 'pending')
        : s.released ? badge('Released', 'ok') : badge('Not yet', 'pending'),
      s.open_regrades ? h('div', {}, badge(`${s.open_regrades} regrade request${s.open_regrades === 1 ? '' : 's'}`, 'bad')) : null] },
    ], rows, { empty: 'No submissions yet.', rowAttrs: (s) => ({ 'data-student': s.student }) }),
  ];
}

/** One student's project: links, the AI draft, and the marks form. */
export function projectSubmission(ctx, c, a, s) {
  const ch = c.course_handle;
  const aid = a.assignment_id;
  const g = s.grade;
  const r = s.review;
  const fresh = r && !r.error && r.attempt === s.attempt;
  const status = statusLine();
  const inputs = {};
  const parts = a.parts.map((p) => {
    const gq = g && g.questions[p.id];
    const draft = r && !r.error ? (r.parts || {})[p.id] : '';
    const m = field(`Marks (out of ${fmt.int(p.points)})`, { type: 'number', min: 0, max: p.points, step: 'any', value: gq ? gq.marks : '' });
    const fb = field('Feedback to the student', { tag: 'textarea', rows: 5, value: gq ? gq.feedback : (draft || '') },
      gq ? null : draft ? 'Starts as the AI draft: edit it before saving.' : null);
    inputs[p.id] = { m, fb };
    return h('section', { class: 'box question', 'data-part': p.id },
      h('h3', {}, p.title, ' · ', gq ? marks(gq.marks, gq.max) : pts(p.points)),
      p.guidance && h('div', { class: 'muted' }, prose(p.guidance)),
      draft && h('details', { open: !gq }, h('summary', {}, 'AI review draft'), prose(draft)),
      m.el, fb.el);
  });
  const save = async () => {
    const body = { parts: {} };
    for (const p of a.parts) {
      const v = inputs[p.id].m.input.value;
      if (v === '') throw new Error(`Give marks for ${p.title}.`);
      body.parts[p.id] = { marks: Number(v), feedback: inputs[p.id].fb.input.value };
    }
    const out = await api(`${apiBase(ch, aid)}/submissions/${enc(s.student)}/marks`, { method: 'PUT', body });
    const x = out.grade;
    ctx.refresh(`Marked: ${marks(x.total, x.max)}${x.late_penalty_percent ? ` after the ${x.late_penalty_percent}% late penalty` : ''}. Release grades on the assignment page to show it.`);
  };
  return [
    projectLinks(ch, aid, s.student, s.project),
    r && h('section', { class: 'box', 'data-review': '' },
      h('h2', {}, 'AI review draft ', fresh ? '' : badge(r.error ? 'Failed' : 'For an older attempt', r.error ? 'bad' : 'pending')),
      r.error ? h('p', { class: 'error' }, r.error) : [
        prose(r.overall),
        r.staff_notes && h('div', { class: 'feedback' }, h('div', { class: 'muted small' }, 'For staff only'), prose(r.staff_notes)),
        h('p', { class: 'muted small' }, `Drafted ${when(r.reviewed_at)} by ${r.model || 'the AI'} for commit ${String(r.commit || '').slice(0, 7)}.`)]),
    !r && h('p', { class: 'muted' }, 'No AI review yet: draft reviews from the assignment page, or mark it directly.'),
    h('h2', {}, 'Marks'),
    status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, parts,
      h('div', { class: 'actions' }, actionButton('Save marks', save, { kind: 'primary', status }))),
  ];
}

// ------------------------------------------------------------------ student

function submitForm(ctx, ch, aid, mine) {
  const status = statusLine();
  const prev = mine && mine.project;
  const pdf = h('input', { type: 'file', accept: 'application/pdf,.pdf', id: 'writeup-file' });
  const repo = field('GitHub repository', { value: prev ? prev.repo.url : '', placeholder: 'https://github.com/your-org/your-repo', autocomplete: 'off' });
  const ref = field('Branch', { value: prev ? prev.repo.ref : '', placeholder: 'main' }, 'Empty: the default branch. The commit it points to now is what gets marked.');
  const outputs = field('Outputs directory', { value: prev ? prev.repo.outputs_dir : '', placeholder: 'results' }, 'The folder in the repository with your results: figures, logs, metrics.');
  const go = async () => {
    if (!pdf.files[0] && !prev) throw new Error('Choose your write-up (a PDF).');
    if (!repo.input.value.trim() || !outputs.input.value.trim()) throw new Error('Give the repository and the outputs directory.');
    const form = new FormData();
    if (pdf.files[0]) form.append('writeup', pdf.files[0]);
    form.append('repo_url', repo.input.value.trim());
    form.append('ref', ref.input.value.trim());
    form.append('outputs_dir', outputs.input.value.trim());
    const r = await apiForm(`${apiBase(ch, aid)}/project-submissions`, form);
    ctx.refresh(`Submitted (attempt ${r.attempt}): commit ${r.project.repo.commit.slice(0, 7)} of ${r.project.repo.owner}/${r.project.repo.name} and ${r.project.writeup.name}.`);
  };
  return h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault(), 'data-submit-project': '' },
    status,
    h('div', { class: 'field' }, h('label', { for: 'writeup-file' }, 'Write-up (PDF)'), pdf,
      prev && h('div', { class: 'hint' }, `Leave empty to keep ${prev.writeup.name}.`)),
    repo.el, ref.el, outputs.el,
    h('div', { class: 'actions' }, actionButton(prev ? 'Submit again' : 'Submit', go, { kind: 'primary', status })));
}

/** A box that asks the tutor about the project and opens the conversation. */
export function askTutor(ctx, ch, aid) {
  const status = statusLine();
  const q = field('Ask the tutor about your project', { tag: 'textarea', rows: 3, maxlength: 8000, placeholder: 'e.g. How should I evaluate lane detection without ground truth?' });
  const go = async () => {
    const message = q.input.value.trim();
    if (!message) throw new Error('Write your question first.');
    const t = await api(`${apiBase(ch, aid)}/threads`, { method: 'POST', body: { question_id: null } });
    sessionStorageSet(`aita.ask.${t.thread_id}`, message);
    ctx.navigate(`${coursePath(ch)}/threads/${enc(t.thread_id)}`);
  };
  return h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault(), 'data-ask': '' }, status, q.el,
    h('div', { class: 'actions' }, actionButton('Ask', go, { kind: 'primary', status })));
}

function sessionStorageSet(k, v) {
  try { sessionStorage.setItem(k, v); } catch { /* private mode: the student types it again */ }
}

function sessionStorageTake(k) {
  try { const v = sessionStorage.getItem(k); sessionStorage.removeItem(k); return v; } catch { return null; }
}

/** The message box under a student's own conversation; sends a question waiting from askTutor. */
export function composer(ctx, tid) {
  const status = statusLine();
  const q = field('Your message', { tag: 'textarea', rows: 3, maxlength: 8000 });
  const live = h('div', { class: 'turn tutor', hidden: true, 'data-live': '' });
  const send = async (message) => {
    if (!message) throw new Error('Write your message first.');
    live.hidden = false;
    live.replaceChildren(h('div', { class: 'muted small' }, 'You'), h('p', { class: 'pre-wrap' }, message),
      h('div', { class: 'muted small' }, 'Tutor'));
    const out = h('div', { class: 'prose' });
    live.append(out);
    let text = '';
    let error = null;
    await apiStream(`/threads/${enc(tid)}/messages`, { message, client: 'console' }, (ev) => {
      if (ev.type === 'delta') { text += ev.text; out.replaceChildren(...markdown(text)); }
      if (ev.type === 'error') error = ev.detail;
    });
    if (error) throw new Error(error);
    ctx.refresh();
  };
  const pending = sessionStorageTake(`aita.ask.${tid}`);
  if (pending) setTimeout(() => send(pending).catch((e) => status.show(e.message, 'error')), 0);
  return [live, h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault(), 'data-composer': '' }, status, q.el,
    h('div', { class: 'actions' }, actionButton('Send', () => send(q.input.value.trim()), { kind: 'primary', status })))];
}

export async function studentProject(ctx, c, row, a, threads) {
  const ch = c.course_handle;
  const aid = a.assignment_id;
  const mine = row.my_submission && row.my_submission.grade
    ? await api(`${apiBase(ch, aid)}/submissions/me`) : row.my_submission;   // with the regrade requests
  const closed = a.status === 'closed';
  const g = mine && mine.grade;
  const due = a.my_due_at;
  const extended = due && a.due_at && due !== a.due_at;
  const used = threads.filter((t) => t.turn_count > 0);
  return [
    h('p', { class: 'muted' }, `${a.parts.length} part${a.parts.length === 1 ? '' : 's'} · ${pts(a.total_points)} · hand in a PDF write-up and a GitHub repository`),
    due && h('p', { 'data-dates': '' }, `Due ${when(due)}${extended ? ' (your extension)' : ''}. ${lateText(a.late_policy)}`),
    prose(a.preamble),
    h('h2', {}, g ? 'Marks and feedback' : 'How it is marked'),
    partsList(a.parts, g, (pid) => studentRequests(ctx, ch, aid, mine, pid)),
    h('h2', {}, 'Your work'),
    mine ? [
      h('p', { 'data-work': '' }, `Submitted ${when(mine.submitted_at)}`, mine.attempt > 1 ? ` (attempt ${mine.attempt})` : '', '. ',
        mine.late ? [lateBadge(mine.late), ' '] : null,
        g ? h('strong', {}, `Grade: ${marks(g.total, g.max)}.`) : 'Your marks appear here when the instructor releases them.',
        g && g.late_penalty_percent ? ` That is ${marks(g.raw_total, g.max)} less the ${g.late_penalty_percent}% late penalty.` : ''),
      projectLinks(ch, aid, 'me', mine.project)]
      : h('p', { 'data-work': '' }, closed ? 'You did not submit this project.' : 'Not submitted yet.'),
    !closed && [h('h2', {}, mine ? 'Submit again' : 'Submit'),
      h('p', { class: 'muted' }, 'Push your code, a README and your outputs to GitHub first. AI-TA records the commit your branch points to when you submit; later pushes need a new submission.'),
      submitForm(ctx, ch, aid, mine)],
    a.tutor && !closed && [h('h2', {}, 'Ask the tutor'), askTutor(ctx, ch, aid)],
    used.length > 0 && [
      h('h2', {}, 'Your conversations with the tutor'),
      table([
        { label: 'About', cell: (t) => link(`${coursePath(ch)}/threads/${enc(t.thread_id)}`, t.question_id || 'The project') },
        { label: 'Messages', cell: (t) => t.turn_count, cls: 'num' },
        { label: 'Last', cell: (t) => when(t.last_turn_at) },
      ], used)],
  ];
}
