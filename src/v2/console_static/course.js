// Course pages (console step 4): create a course, the student join page, the
// course page (overview for everyone; assignments, members and settings for
// staff), an assignment's submissions, conversations and questions, one
// submission and one conversation. Students' own assignment pages are in
// student.js (step 5).
import { api, ApiError, apiStream } from './api.js';
import { badge, h, link } from './dom.js';
import { markdown } from './markdown.js';
import { composer, projectForm, projectSubmission, projectSubmissions, projectTab } from './project.js';
import { fromLocalInput, KIND_HINT, kindBadge, lateBadge, NOTEBOOK_KINDS, toLocalInput } from './schedule.js';
import { historyTable, questionReview, regradeQueue, REVIEW, staffBadge, staffNote, staffRequests, staffTests } from './regrades.js';
import { myAssignments, studentAssignment } from './student.js';
import { actionButton, field, fmt, statusLine, table, tabs } from './ui.js';

const enc = encodeURIComponent;
const ROLE = { student: 'Student', ta: 'Teaching assistant', instructor: 'Instructor' };
const MODE = { approval: 'Students ask; you approve', open: 'Anyone with the join link', lti: 'From the LMS' };
const STATUS = { draft: ['Draft', 'pending'], published: ['Published', 'ok'], closed: ['Closed', ''] };
const coursePath = (ch) => `/console/courses/${enc(ch)}`;
const apiCourse = (ch) => `/courses/${enc(ch)}`;
const isStaff = (role) => role === 'instructor' || role === 'ta';

function when(s) {
  return s ? new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function notice(...children) {
  return h('div', { class: 'notice' }, ...children);
}

function prose(text) {
  return h('div', { class: 'prose' }, markdown(text));
}

/** The course and the caller's role in it; null when they may not see it. */
async function loadCourse(ctx, ch) {
  const mine = ctx.me.courses.find((c) => c.course_handle === ch);
  if (!mine && !ctx.me.platform_admin) return null;
  if (mine && mine.status === 'pending') return { pending: true, course_name: mine.course_name || ch };
  try {
    return await api(apiCourse(ch));
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 403)) return null;
    throw err;
  }
}

// ------------------------------------------------------------------ create

export async function newCoursePage(ctx) {
  ctx.setCrumbs([['New course', null]]);
  const orgs = ctx.me.orgs.filter((o) => o.status === 'active' && o.org_status === 'active');
  if (!orgs.length) {
    return [h('h1', {}, 'New course'), notice(h('p', {},
      "You can create courses once an institution has approved you as an instructor. Ask your institution's AI-TA administrator for its join link."))];
  }
  const wanted = new URLSearchParams(location.search).get('org');
  const status = statusLine();
  const org = field('Institution', { tag: 'select', options: orgs.map((o) => [o.org_id, o.name]),
    value: orgs.some((o) => o.org_id === wanted) ? wanted : orgs[0].org_id });
  const cid = field('Course code', { required: true, maxlength: 40, placeholder: 'CP260' });
  const term = field('Term', { required: true, maxlength: 40, placeholder: '2027-jan' },
    'The course code and term make the course address, so they cannot be changed later.');
  const name = field('Course name', { required: true, maxlength: 200, placeholder: 'Perception' });
  const topics = field('Topics', { tag: 'textarea', rows: 3, placeholder: 'Cameras, IMUs, filtering, SLAM…' },
    'The tutor uses these to stay on the subject.');
  const mode = field('Who can join', { tag: 'select', options: [
    ['', "The institution's default"], ['approval', MODE.approval], ['open', MODE.open]] });
  const create = async () => {
    if (!cid.input.value.trim() || !term.input.value.trim() || !name.input.value.trim()) {
      throw new Error('Enter a course code, a term and a name.');
    }
    const body = { course_id: cid.input.value.trim(), term_id: term.input.value.trim(),
      course_name: name.input.value.trim(), course_topics: topics.input.value.trim() };
    if (mode.input.value) body.enrollment_mode = mode.input.value;
    const c = await api(`/orgs/${enc(org.input.value)}/courses`, { method: 'POST', body });
    ctx.refresh(`${c.course_name} is created. Next: describe it in Settings, then share the join link from Members.`,
      coursePath(c.course_handle));
  };
  return [
    h('h1', {}, 'New course'),
    status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() },
      orgs.length > 1 ? org.el : null, cid.el, term.el, name.el, topics.el, mode.el,
      h('div', { class: 'actions' }, actionButton('Create course', create, { kind: 'primary', status }))),
  ];
}

// ------------------------------------------------------------------ join (students)

export async function joinCoursePage(ctx, code) {
  ctx.setCrumbs([['Join a course', null]]);
  let c;
  try {
    c = await api(`/join/${enc(code)}`);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 404) throw err;
    return [h('h1', {}, 'Join a course'), notice(h('p', {}, err.message))];
  }
  ctx.setCrumbs([[c.course_name, null], ['Join', null]]);
  const status = statusLine();
  const about = h('dl', { class: 'kv' },
    h('dt', {}, 'Institution'), h('dd', {}, c.institution || '—'),
    h('dt', {}, 'Term'), h('dd', {}, c.term_id || '—'),
    c.instructor_name && [h('dt', {}, 'Instructor'), h('dd', {}, c.instructor_name)]);
  let body;
  if (c.your_role && c.your_status === 'active') {
    body = h('p', {}, `You are already in this course as ${ROLE[c.your_role].toLowerCase()}. `,
      link(coursePath(c.course_handle), 'Go to the course'), '.');
  } else if (c.your_status === 'pending') {
    body = notice(h('p', {}, 'Your request to join is waiting for the instructor to approve it.'));
  } else if (c.your_status === 'removed') {
    body = notice(h('p', {}, 'You were removed from this course. Contact the instructor.'));
  } else if (c.enrollment_mode === 'lti') {
    body = notice(h('p', {}, 'This course is run from your LMS. Open it from your course page there.'));
  } else if (!c.enabled) {
    body = notice(h('p', {}, 'Joining this course is turned off. Ask the instructor.'));
  } else {
    const open = c.enrollment_mode === 'open';
    body = [
      h('p', {}, open ? 'Join to see its assignments and use the tutor.'
        : 'Ask to join. The instructor approves the request, and then you can see its assignments.'),
      status,
      actionButton(open ? 'Join the course' : 'Ask to join', async () => {
        const r = await api(`/join/${enc(code)}`, { method: 'POST' });
        if (r.status === 'active') ctx.refresh(`You joined ${c.course_name}.`, coursePath(r.course_handle));
        else ctx.refresh('Request sent. The instructor will approve it.');
      }, { kind: 'primary', status }),
    ];
  }
  return [h('h1', {}, c.course_name), about, body];
}

// ------------------------------------------------------------------ course page

const TABS = [['overview', 'Overview'], ['assignments', 'Assignments'], ['regrades', 'Regrades'], ['members', 'Members'], ['settings', 'Settings']];

export async function coursePage(ctx, ch, tab) {
  const c = await loadCourse(ctx, ch);
  if (!c) return null;
  if (c.pending) {
    ctx.setCrumbs([[c.course_name, null]]);
    return [h('h1', {}, c.course_name),
      notice(h('p', {}, 'Your request to join this course is waiting for the instructor to approve it.'))];
  }
  const role = c.your_role;
  const visible = TABS.filter(([k]) => (k === 'overview' || isStaff(role)) && (k !== 'settings' || role === 'instructor'));
  tab = tab || 'overview';
  const entry = visible.find(([k]) => k === tab);
  if (!entry) return null;
  ctx.setCrumbs(tab === 'overview' ? [[c.course_name, null]] : [[c.course_name, coursePath(ch)], [entry[1], null]]);
  const view = { overview: overviewView, assignments: assignmentsView, regrades: regradeQueue, members: membersView, settings: settingsView }[tab];
  return [
    h('h1', {}, c.course_name),
    h('p', { class: 'muted' }, [c.term_id, c.course_handle].filter(Boolean).join(' · ')),
    visible.length > 1 ? tabs(visible.map(([k, l]) => [l, k === 'overview' ? coursePath(ch) : `${coursePath(ch)}/${k}`, k === tab])) : null,
    await view(ctx, c, role),
  ];
}

async function overviewView(ctx, c, role) {
  const ch = c.course_handle;
  const instructor = role === 'instructor';
  const status = statusLine();
  const out = [];

  if (c.description) out.push(prose(c.description));
  else if (instructor) out.push(h('p', { class: 'muted' }, 'No description yet. ', link(`${coursePath(ch)}/settings`, 'Write one in Settings'), ': the syllabus, how to set up, where the labs are.'));
  if (c.links.length) {
    out.push(h('ul', { class: 'links' }, c.links.map((l) => h('li', {},
      h('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer' }, l.label)))));
  }

  if (c.environment) out.push(...setupBox(c.environment));

  if (role === 'student') out.push(h('h2', {}, 'Assignments'), await myAssignments(ch));
  out.push(h('h2', {}, 'Announcements'), status);
  if (instructor) {
    const text = field('New announcement', { tag: 'textarea', rows: 3, maxlength: 5000 }, 'Markdown works here.');
    out.push(h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, text.el,
      h('div', { class: 'actions' }, actionButton('Post', async () => {
        if (!text.input.value.trim()) throw new Error('Write the announcement first.');
        await api(`${apiCourse(ch)}/announcements`, { method: 'POST', body: { text: text.input.value } });
        ctx.refresh('Announcement posted.');
      }, { kind: 'primary', status }))));
  }
  out.push(c.announcements.length
    ? h('div', { class: 'announcements' }, c.announcements.map((a) => h('article', { class: 'box', 'data-announcement': a.id },
      h('div', { class: 'muted small' }, `${when(a.created_at)}${a.by_name ? ` · ${a.by_name}` : ''}`),
      prose(a.text),
      instructor && actionButton('Delete', async () => {
        await api(`${apiCourse(ch)}/announcements/${enc(a.id)}`, { method: 'DELETE' });
        ctx.refresh('Announcement deleted.');
      }, { kind: 'danger', confirm: 'Delete this announcement?', status }))))
    : h('p', { class: 'muted' }, 'No announcements yet.'));

  return out;
}

// ------------------------------------------------------------------ assignments

async function readNotebook(file) {
  if (!file) throw new Error('Choose a notebook (.ipynb) first.');
  try {
    return JSON.parse(await file.text());
  } catch {
    throw new Error(`${file.name} is not a notebook: it isn't valid JSON.`);
  }
}

async function assignmentsView(ctx, c, role) {
  const ch = c.course_handle;
  const instructor = role === 'instructor';
  const { assignments } = await api(`${apiCourse(ch)}/assignments`);
  const status = statusLine();
  const setStatus = (a, s, msg) => async () => {
    await api(`${apiCourse(ch)}/assignments/${enc(a.assignment_id)}`, { method: 'PATCH', body: { status: s } });
    ctx.refresh(msg);
  };
  const out = [status, table([
    { label: 'Assignment', cell: (a) => [link(`${coursePath(ch)}/assignments/${enc(a.assignment_id)}`, a.title || a.assignment_id),
      h('div', { class: 'muted small' }, a.assignment_id)] },
    { label: 'Status', cell: (a) => badge(...(STATUS[a.status] || [a.status])) },
    { label: 'Kind', cell: kindBadge },
    { label: 'Points', cell: (a) => fmt.int(a.total_points), cls: 'num' },
    { label: 'Due', cell: (a) => (a.due_at ? when(a.due_at) : '—') },
    instructor && { label: '', cell: (a) => h('div', { class: 'actions' },
      a.status !== 'published' && actionButton('Publish', setStatus(a, 'published', `${a.title} is published.`),
        { kind: 'primary', confirm: `Publish ${a.title}? Students will see it.`, status }),
      a.status === 'published' && actionButton('Close', setStatus(a, 'closed', `${a.title} is closed.`),
        { confirm: `Close ${a.title}? Students can no longer submit.`, status })) },
  ].filter(Boolean), assignments, { empty: 'No assignments yet.', rowAttrs: (a) => ({ 'data-assignment': a.assignment_id }) })];

  if (instructor) {
    const upStatus = statusLine();
    const file = h('input', { type: 'file', accept: '.ipynb,application/json', id: 'upload-file' });
    const aid = field('Assignment id', { maxlength: 100, pattern: '[A-Za-z0-9][A-Za-z0-9_.\\-]*', placeholder: 'lab1' },
      'Letters, digits, "_", "-" and ".". Uploading again with the same id replaces the assignment and keeps its submissions.');
    const title = field('Title', { maxlength: 200, placeholder: 'From the notebook' });
    const kind = field('Kind', { tag: 'select', options: NOTEBOOK_KINDS },
      'For a new assignment. Lab: tutor on. Quiz: tutor off. Practice: not graded. Dates are set on the assignment page.');
    const agents = h('input', { type: 'checkbox', id: 'upload-agents' });
    const publish = h('input', { type: 'checkbox', id: 'upload-publish' });
    file.addEventListener('change', () => {
      const f = file.files[0];
      if (f && !aid.input.value) aid.input.value = f.name.replace(/\.ipynb$/i, '').replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^[^A-Za-z0-9]+/, '');
    });
    const upload = async () => {
      const nb = await readNotebook(file.files[0]);
      if (!aid.input.value || !aid.input.checkValidity()) throw new Error('Enter a valid assignment id.');
      const r = await api(`${apiCourse(ch)}/assignments`, { method: 'POST', body: {
        assignment_id: aid.input.value, notebook: nb, title: title.input.value.trim() || null,
        allow_agents: agents.checked, publish: publish.checked, kind: kind.input.value } });
      const head = `${r.title} uploaded (version ${r.version}, ${r.num_questions} questions, ${fmt.int(r.total_points)} points, ${r.format} format).`;
      ctx.refresh(r.warnings.length ? `${head} Check: ${r.warnings.join(' ')}` : head);
    };
    out.push(
      h('h2', {}, 'Upload a notebook'),
      h('p', { class: 'muted' }, 'An instructor notebook in nbgrader, otter or AI-TA format, with solutions and rubrics. Students get it without them.'),
      upStatus,
      h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault(), 'data-upload': '' },
        h('div', { class: 'field' }, h('label', { for: 'upload-file' }, 'Notebook'), file),
        aid.el, title.el, kind.el,
        h('label', { class: 'check' }, agents, " Allow students' own AI agents (through MCP)"),
        h('label', { class: 'check' }, publish, ' Publish now (otherwise it stays a draft that only staff see)'),
        h('div', { class: 'actions' }, actionButton('Upload', upload, { kind: 'primary', status: upStatus }))),
      h('h2', {}, 'New project'),
      h('p', { class: 'muted' }, 'An open-ended project with no notebook: a brief, and the parts you mark it on. Students hand in a PDF write-up and a GitHub repository.'),
      h('details', { 'data-new-project': '' }, h('summary', {}, 'Create a project'), projectForm(ctx, ch, null)),
    );
  }
  return out;
}

// ------------------------------------------------------------------ members

async function membersView(ctx, c, role) {
  const ch = c.course_handle;
  const instructor = role === 'instructor';
  const { members } = await api(`${apiCourse(ch)}/members`);
  const status = statusLine();
  const put = (m, body, msg) => async () => {
    await api(`${apiCourse(ch)}/members/${enc(m.email)}`, { method: 'PUT', body: { role: m.role, status: m.status, name: m.name || '', ...body } });
    ctx.refresh(msg);
  };
  const remove = (m, msg) => async () => {
    await api(`${apiCourse(ch)}/members/${enc(m.email)}`, { method: 'DELETE' });
    ctx.refresh(msg);
  };
  const pending = members.filter((m) => m.status === 'pending');
  const active = members.filter((m) => m.status === 'active')
    .sort((a, b) => (['instructor', 'ta', 'student'].indexOf(a.role) - ['instructor', 'ta', 'student'].indexOf(b.role)) || a.email.localeCompare(b.email));
  const who = (m) => [h('div', {}, m.name || m.email), m.name && h('div', { class: 'muted small' }, m.email)];
  const out = [status, joinBox(ctx, c, instructor, status)];

  if (pending.length) {
    out.push(h('h2', {}, `Waiting for approval (${pending.length})`), table([
      { label: 'Person', cell: who },
      { label: 'Asked on', cell: (m) => fmt.date(m.updated_at) },
      instructor && { label: '', cell: (m) => h('div', { class: 'actions' },
        actionButton('Approve', put(m, { status: 'active' }, `${m.email} approved.`), { kind: 'primary', status }),
        actionButton('Decline', remove(m, `${m.email}'s request declined.`), { confirm: `Decline ${m.email}?`, status })) },
    ].filter(Boolean), pending, { rowAttrs: (m) => ({ 'data-member': m.email }) }));
    if (instructor && pending.length > 1) {
      out.push(h('div', { class: 'actions' }, actionButton(`Approve all ${pending.length}`, async () => {
        for (const m of pending) await put(m, { status: 'active' }, null)();
        ctx.refresh(`${pending.length} students approved.`);
      }, { confirm: `Approve all ${pending.length} requests?`, status })));
    }
  }

  const counts = { instructor: 0, ta: 0, student: 0 };
  active.forEach((m) => { counts[m.role] = (counts[m.role] || 0) + 1; });
  out.push(h('h2', {}, 'Members'),
    h('p', { class: 'muted' }, `${plural(counts.student, 'student')}, ${plural(counts.ta, 'teaching assistant')}, ${plural(counts.instructor, 'instructor')}.`),
    table([
      { label: 'Person', cell: who },
      { label: 'Role', cell: (m) => ROLE[m.role] || m.role },
      { label: 'Added by', cell: (m) => ({ self: 'Join link', roster: 'Roster', manual: 'Staff', lti: 'LMS', nrps: 'LMS' }[m.source] || m.source || '—') },
      instructor && { label: '', cell: (m) => (m.email === ctx.me.email ? h('span', { class: 'muted' }, 'You') : h('div', { class: 'actions' },
        m.role === 'student' && actionButton('Make TA', put(m, { role: 'ta' }, `${m.email} is now a teaching assistant.`), { status }),
        m.role === 'ta' && actionButton('Make student', put(m, { role: 'student' }, `${m.email} is now a student.`), { status }),
        actionButton('Remove', remove(m, `${m.email} removed.`), { kind: 'danger', confirm: `Remove ${m.email} from the course?`, status }))) },
    ].filter(Boolean), active, { empty: 'No members yet.', rowAttrs: (m) => ({ 'data-member': m.email }) }));

  if (instructor) out.push(addMembers(ctx, ch));
  return out;
}

function joinBox(ctx, c, instructor, status) {
  const ch = c.course_handle;
  const set = (body, msg) => async () => {
    await api(`${apiCourse(ch)}/join-link`, { method: 'POST', body });
    ctx.refresh(msg);
  };
  if (c.enrollment_mode === 'lti') {
    return h('div', { class: 'box' }, h('p', {}, 'Members of this course come from the LMS. Students open it from the LMS course page.'),
      instructor && actionButton('Sync the roster from the LMS', async () => {
        const r = await api(`${apiCourse(ch)}/lti/roster-sync`, { method: 'POST' });
        ctx.refresh(`Roster synced: ${r.added?.length ?? 0} added, ${r.removed?.length ?? 0} removed.`);
      }, { status }));
  }
  const join = c.join;
  if (!join || !join.code) {
    return h('div', { class: 'box' },
      h('p', {}, h('strong', {}, 'Join link: '), 'students follow it, sign in and ask to join (or join directly, if anyone with the link may).'),
      instructor ? actionButton('Create a join link', set({ enabled: true }, 'Join link created. Share it with your students.'), { kind: 'primary', status })
        : h('p', { class: 'muted' }, 'The instructor has not created one yet.'));
  }
  const url = `${location.origin}/console/join/${enc(join.code)}`;
  const copy = h('button', { type: 'button', onclick: async (e) => {
    try { await navigator.clipboard.writeText(url); e.target.textContent = 'Copied'; } catch { e.target.textContent = 'Select and copy the link'; }
  } }, 'Copy');
  return h('div', { class: 'box' },
    h('p', {}, h('strong', {}, 'Join link'), join.enabled ? ` · ${c.enrollment_mode === 'open' ? 'students join directly' : 'you approve each request'}` : ' · turned off',
      !join.enabled && [' ', badge('Off', 'bad')]),
    join.enabled && h('div', { class: 'inline-form' }, h('code', { class: 'copyable' }, url), copy),
    instructor && h('div', { class: 'actions' },
      join.enabled
        ? actionButton('Turn off', set({ enabled: false }, 'Join link turned off. Nobody can join until you turn it on.'), { confirm: 'Stop new students from joining?', status })
        : actionButton('Turn on', set({ enabled: true }, 'Join link turned on.'), { kind: 'primary', status }),
      actionButton('Make a new link', set({ enabled: true, reissue: true }, 'New join link made. The old one no longer works.'),
        { confirm: 'Make a new link? The old one stops working.', status })));
}

function addMembers(ctx, ch) {
  const status = statusLine();
  const email = field('E-mail', { type: 'email', autocomplete: 'off', placeholder: 'name@iisc.ac.in' });
  const name = field('Name', { autocomplete: 'off' });
  const role = field('Role', { tag: 'select', options: [['student', 'Student'], ['ta', 'Teaching assistant'], ['instructor', 'Instructor']] });
  const add = async () => {
    const e = email.input.value.trim().toLowerCase();
    if (!e || !email.input.checkValidity()) throw new Error('Enter a valid e-mail address.');
    await api(`${apiCourse(ch)}/members/${enc(e)}`, { method: 'PUT', body: { role: role.input.value, status: 'active', name: name.input.value.trim() } });
    ctx.refresh(`${e} added as ${ROLE[role.input.value].toLowerCase()}.`);
  };
  const csv = field('Roster (CSV)', { tag: 'textarea', rows: 5, placeholder: 'name,email,roll_no\nAsha Rao,asha@iisc.ac.in,22-1-001' },
    'Columns name and email; roll_no is optional. You can also choose a file.');
  const file = h('input', { type: 'file', accept: '.csv,text/csv', 'aria-label': 'Roster file' });
  file.addEventListener('change', async () => { if (file.files[0]) csv.input.value = await file.files[0].text(); });
  const csvRole = field('Add them as', { tag: 'select', options: [['student', 'Students'], ['ta', 'Teaching assistants']] });
  const importCsv = async () => {
    if (!csv.input.value.trim()) throw new Error('Paste the roster or choose a file.');
    const r = await api(`${apiCourse(ch)}/members/import`, { method: 'POST', body: { csv: csv.input.value, role: csvRole.input.value } });
    const skipped = r.skipped.length ? ` Skipped ${r.skipped.length}: ${r.skipped.slice(0, 5).map((s) => (s.row && s.row.email) || `line ${s.line}`).join(', ')}${r.skipped.length > 5 ? '…' : ''}.` : '';
    ctx.refresh(`Roster imported: ${r.added.length} added, ${r.unchanged.length} already in the course.${skipped}`);
  };
  return [
    h('h2', {}, 'Add people'),
    status,
    h('form', { class: 'inline-form', onsubmit: (e) => e.preventDefault() }, email.el, name.el, role.el,
      actionButton('Add', add, { kind: 'primary', status })),
    h('details', { class: 'box' }, h('summary', {}, 'Import a roster'),
      h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, csv.el, file, csvRole.el,
        h('div', { class: 'actions' }, actionButton('Import', importCsv, { kind: 'primary', status })))),
  ];
}

// ------------------------------------------------------------------ settings

function linksText(links) {
  return links.map((l) => `${l.label} | ${l.url}`).join('\n');
}

function parseLinks(text) {
  return text.split('\n').map((s) => s.trim()).filter(Boolean).map((line) => {
    const bar = line.lastIndexOf('|');
    if (bar >= 0) return { label: line.slice(0, bar).trim(), url: line.slice(bar + 1).trim() };
    const sp = line.lastIndexOf(' ');
    return sp > 0 ? { label: line.slice(0, sp).trim(), url: line.slice(sp + 1) } : { label: line, url: line };
  });
}

async function settingsView(ctx, c) {
  const ch = c.course_handle;
  const status = statusLine();
  const name = field('Course name', { required: true, maxlength: 200, value: c.course_name });
  const topics = field('Topics', { tag: 'textarea', rows: 3, value: c.course_topics || '' }, 'The tutor uses these to stay on the subject.');
  const desc = field('Description', { tag: 'textarea', rows: 10, maxlength: 20000, value: c.description },
    'Shown at the top of the course page, in markdown: # headings, **bold**, lists, [links](https://…).');
  const links = field('Links', { tag: 'textarea', rows: 4, value: linksText(c.links), placeholder: 'Syllabus | https://…\nGitHub Classroom | https://classroom.github.com/…' },
    'One per line: a label, a bar, then the address.');
  const mode = field('Who can join', { tag: 'select', value: c.enrollment_mode,
    options: Object.entries(MODE).map(([k, v]) => [k, v === MODE.approval ? 'Students ask; the instructor approves' : v]) });
  const tutor = h('input', { type: 'checkbox', id: 'set-tutor', checked: c.isactive_tutor !== false });
  const assess = h('input', { type: 'checkbox', id: 'set-assess', checked: c.assessment_enabled !== false });
  const regrades = field('Regrade requests per question', { type: 'number', min: 0, max: 5, step: 1, value: c.regrade_requests_per_question ?? 1 },
    'How many times a student may ask for a regrade of one question, after grades are released. 0 turns requests off.');
  const save = async () => {
    await api(apiCourse(ch), { method: 'PATCH', body: {
      course_name: name.input.value, course_topics: topics.input.value, description: desc.input.value,
      links: parseLinks(links.input.value), enrollment_mode: mode.input.value,
      isactive_tutor: tutor.checked, assessment_enabled: assess.checked,
      regrade_requests_per_question: Number(regrades.input.value || 0) } });
    ctx.refresh('Settings saved.');
  };
  const out = [status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() },
      name.el, topics.el, desc.el, links.el, mode.el,
      h('label', { class: 'check' }, tutor, ' The tutor answers students'),
      h('label', { class: 'check' }, assess, " Keep progress notes on each student's conversations (staff only)"),
      regrades.el,
      h('div', { class: 'actions' }, actionButton('Save settings', save, { kind: 'primary', status })))];

  out.push(...environmentForm(ctx, c));

  const lti = await api(`${apiCourse(ch)}/lti`).catch(() => null);
  if (lti && lti.contexts.length) {
    out.push(h('h2', {}, 'LMS'), table([
      { label: 'LMS course', cell: (x) => [x.context_title || x.context_key, h('div', { class: 'muted small' }, x.lms || '')] },
      { label: 'Roster', cell: (x) => (x.roster_service ? badge('Yes', 'ok') : badge('No')) },
      { label: 'Grades', cell: (x) => (x.grade_service ? badge('Yes', 'ok') : badge('No')) },
      { label: 'Check', cell: (x) => (x.check ? Object.entries(x.check).map(([k, v]) => h('div', { class: 'small' }, `${k}: ${v}`)) : '—') },
    ], lti.contexts), h('div', { class: 'actions' }, actionButton('Check the connection', async () => {
      const r = await api(`${apiCourse(ch)}/lti?check=true`);
      status.show(r.contexts.map((x) => `${x.context_title || x.context_key}: ${Object.entries(x.check || {}).map(([k, v]) => `${k} ${v}`).join(', ')}`).join(' · '));
    }, { status })));
  }
  return out;
}

// ------------------------------------------------------------------ Python environment (8e)

/** The conda environment's name, from the `name:` line of an environment.yml. */
function envName(env) {
  const m = /^name:\s*([^\s#]+)/m.exec(env.file || '');
  return m ? m[1] : env.kernel_name;
}

function setupCommands(env) {
  const display = env.display_name || env.kernel_name;
  if (env.file_name === 'requirements.txt') {
    return [
      `python -m venv ${env.kernel_name}-env`,
      `source ${env.kernel_name}-env/bin/activate      # Windows: ${env.kernel_name}-env\\Scripts\\activate`,
      'pip install -r requirements.txt ipykernel jupyterlab jupyterlab-aita',
      `python -m ipykernel install --user --name ${env.kernel_name} --display-name "${display}"`,
      'jupyter lab',
    ].join('\n');
  }
  return [
    'conda env create -f environment.yml',
    `conda activate ${envName(env)}`,
    `python -m ipykernel install --user --name ${env.kernel_name} --display-name "${display}"`,
    'jupyter lab',
  ].join('\n');
}

/** "Setting up" on the course page: the kernel, the file and the commands. */
function setupBox(env) {
  const display = env.display_name || env.kernel_name;
  const out = [h('h2', {}, 'Setting up')];
  out.push(h('p', {}, 'The notebooks run in the course environment, ', h('strong', {}, display),
    ` (kernel ${env.kernel_name}). `,
    env.setup_url ? ['Follow ', h('a', { href: env.setup_url, target: '_blank', rel: 'noopener noreferrer' }, 'the setup instructions'), ', or in short:'] : 'To set it up on your computer:'));
  if (env.file) {
    const url = URL.createObjectURL(new Blob([env.file], { type: 'text/plain' }));
    out.push(h('p', {}, h('a', { class: 'button', href: url, download: env.file_name || 'environment.yml' }, `Download ${env.file_name || 'environment.yml'}`)));
  }
  out.push(h('pre', { class: 'commands' }, setupCommands(env)));
  out.push(h('p', { class: 'muted small' }, 'Then open the notebook from the course and choose the ', h('strong', {}, display),
    ' kernel if JupyterLab asks. ',
    env.colab_packages ? 'In Google Colab, run the first cell of the notebook: it installs what the course needs and opens the tutor panel.' : ''));
  return out;
}

/** Settings: the course environment. */
function environmentForm(ctx, c) {
  const ch = c.course_handle;
  const env = c.environment || {};
  const status = statusLine();
  const kernel = field('Kernel name', { maxlength: 64, value: env.kernel_name || '', placeholder: 'cp260', pattern: '[a-z0-9][a-z0-9._\\-]*' },
    'Lowercase, as in ipykernel install --name. Released notebooks ask JupyterLab for this kernel.');
  const display = field('Shown as', { maxlength: 100, value: env.display_name || '', placeholder: 'CP260 (2027)' });
  const fileName = field('File', { tag: 'select', value: env.file_name || 'environment.yml',
    options: [['environment.yml', 'environment.yml (conda)'], ['requirements.txt', 'requirements.txt (pip)']] });
  const file = field('Contents', { tag: 'textarea', rows: 8, maxlength: 50000, value: env.file || '', class: 'mono' },
    'Students download it from the course page.');
  const pick = h('input', { type: 'file', accept: '.yml,.yaml,.txt', 'aria-label': 'Load the file' });
  pick.addEventListener('change', async () => {
    const f = pick.files[0];
    if (!f) return;
    file.input.value = await f.text();
    fileName.input.value = /\.txt$/i.test(f.name) ? 'requirements.txt' : 'environment.yml';
  });
  const url = field('Setup instructions', { value: env.setup_url || '', placeholder: 'https://github.com/…/starter' },
    'A link students follow, such as the course starter repository.');
  const colab = h('input', { type: 'checkbox', id: 'env-colab', checked: Array.isArray(env.colab_packages) });
  const pkgs = field('Colab packages', { tag: 'textarea', rows: 3, value: (env.colab_packages || []).join('\n'), placeholder: 'filterpy>=1.4.5\nopen3d' },
    "One per line, as for pip. Colab already has numpy, scipy, pandas, matplotlib and OpenCV.");
  const save = async () => {
    if (!kernel.input.value.trim()) throw new Error('Give the kernel name first.');
    await api(apiCourse(ch), { method: 'PATCH', body: { environment: {
      kernel_name: kernel.input.value.trim(), display_name: display.input.value.trim(),
      file_name: fileName.input.value, file: file.input.value, setup_url: url.input.value.trim(),
      colab_packages: colab.checked ? pkgs.input.value.split('\n').map((x) => x.trim()).filter(Boolean) : null,
    } } });
    ctx.refresh('Environment saved. Notebooks students download from now on use it.');
  };
  const remove = async () => {
    await api(apiCourse(ch), { method: 'PATCH', body: { environment: null } });
    ctx.refresh('Environment removed.');
  };
  return [h('h2', {}, 'Python environment'),
    h('p', { class: 'muted' }, 'Notebooks students download name this kernel, and the course page shows how to set it up.'),
    status,
    h('form', { class: 'stack-form', 'data-environment': '', onsubmit: (e) => e.preventDefault() },
      kernel.el, display.el, fileName.el, file.el, h('div', { class: 'field' }, pick), url.el,
      h('label', { class: 'check' }, colab, ' Add a Colab setup cell to notebooks (installs the tutor panel and these packages; does nothing outside Colab)'),
      pkgs.el,
      h('div', { class: 'actions' }, actionButton('Save environment', save, { kind: 'primary', status }),
        c.environment && actionButton('Remove', remove, { kind: 'danger', confirm: 'Remove the course environment? Notebooks go back to the kernel they were uploaded with.', status })))];
}

// ------------------------------------------------------------------ one assignment

/** A student page that is null (not found) when the assignment is hidden from them. */
async function studentPage(render) {
  try {
    return await render();
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
}

const A_TABS = [['submissions', 'Submissions'], ['conversations', 'Conversations'], ['questions', 'Questions'], ['settings', 'Settings']];

export async function assignmentPage(ctx, ch, aid, tab) {
  const c = await loadCourse(ctx, ch);
  if (!c || c.pending) return null;
  if (!isStaff(c.your_role)) return tab ? null : studentPage(() => studentAssignment(ctx, c, aid));
  let a;
  try {
    a = await api(`${apiCourse(ch)}/assignments/${enc(aid)}`);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  tab = tab || 'submissions';
  const isProject = a.kind === 'project';
  const aTabs = A_TABS.map(([k, l]) => (isProject && k === 'questions' ? ['project', 'Project'] : [k, l]))
    .filter(([k]) => k !== 'settings' || c.your_role === 'instructor');
  const entry = aTabs.find(([k]) => k === tab);
  if (!entry) return null;
  const here = `${coursePath(ch)}/assignments/${enc(aid)}`;
  ctx.setCrumbs([[c.course_name, coursePath(ch)], ['Assignments', `${coursePath(ch)}/assignments`], [a.title || aid, null]]);
  const view = { submissions: submissionsView, conversations: conversationsView, questions: questionsView, project: projectTab, settings: aSettingsView }[tab];
  return [
    h('h1', {}, a.title || aid, ' ', badge(...(STATUS[a.status] || [a.status])), ' ', kindBadge(a)),
    h('p', { class: 'muted' }, `${aid} · ${plural(a.num_questions, isProject ? 'part' : 'question')} · ${fmt.int(a.total_points)} points · version ${a.version}`),
    h('p', { class: 'muted', 'data-schedule': '' }, scheduleText(a)),
    tabs(aTabs.map(([k, l]) => [l, k === 'submissions' ? here : `${here}/${k}`, k === tab])),
    await view(ctx, c, a),
  ];
}

function scheduleText(a) {
  const parts = [a.tutor ? 'Tutor on' : 'Tutor off', a.graded ? 'graded' : 'not graded'];
  parts.push(a.open_at ? `opens ${when(a.open_at)}` : 'open now');
  if (a.due_at) parts.push(`due ${when(a.due_at)}`);
  return parts.join(' · ');
}

async function aSettingsView(ctx, c, a) {
  const ch = c.course_handle;
  const base = `${apiCourse(ch)}/assignments/${enc(a.assignment_id)}`;
  const status = statusLine();
  const kind = field('Kind', { tag: 'select', options: a.kind === 'project' ? [['project', 'Project']] : NOTEBOOK_KINDS, value: a.kind, disabled: a.kind === 'project' }, KIND_HINT[a.kind]);
  kind.input.addEventListener('change', () => { kind.el.querySelector('.hint').textContent = KIND_HINT[kind.input.value]; });
  const tutor = field('Tutor', { tag: 'select', value: a.tutor ? 'on' : 'off', options: [['on', 'On: the tutor answers students'], ['off', 'Off: the tutor refuses']] },
    "Changing the kind resets this to the kind's default. Off only stops AI-TA's tutor: a quiz that must be done without any AI needs invigilation.");
  const openAt = field('Opens', { type: 'datetime-local', value: toLocalInput(a.open_at) }, 'Empty: open as soon as it is published. Before this, students cannot get the notebook, the tutor or submit.');
  const dueAt = field('Due', { type: 'datetime-local', value: toLocalInput(a.due_at) }, `In your time zone (${Intl.DateTimeFormat().resolvedOptions().timeZone}). Empty: no due date.`);
  const lp = a.late_policy || { mode: 'accept' };
  const mode = field('Late work', { tag: 'select', value: lp.mode, options: [['accept', 'Accept it, marked late'], ['penalty', 'Accept it with a penalty'], ['refuse', 'Refuse it']] });
  const pen = field('Penalty per started day (%)', { type: 'number', min: 0, max: 100, step: 'any', value: lp.penalty_percent_per_day || 0 });
  const cut = field('Refuse after (days late)', { type: 'number', min: 0, step: 'any', value: lp.cutoff_days ?? '' }, 'Empty: no limit.');
  const showPenalty = () => { pen.el.hidden = cut.el.hidden = mode.input.value !== 'penalty'; };
  mode.input.addEventListener('change', showPenalty);
  showPenalty();
  const save = async () => {
    const body = { open_at: fromLocalInput(openAt.input.value), due_at: fromLocalInput(dueAt.input.value),
      late_policy: { mode: mode.input.value, penalty_percent_per_day: Number(pen.input.value) || 0,
        cutoff_days: mode.input.value === 'penalty' && cut.input.value ? Number(cut.input.value) : null } };
    if (kind.input.value !== a.kind) body.kind = kind.input.value;
    else body.tutor = tutor.input.value === 'on';
    const r = await api(base, { method: 'PATCH', body });
    const lms = r.lms ? (r.lms.error ? ` The LMS grade column was not updated: ${r.lms.error}`
      : ` LMS grade column: ${Object.values(r.lms.dates).join(', ')}.`) : '';
    ctx.refresh(`Saved.${lms}`);
  };

  const students = (await api(`${apiCourse(ch)}/members?status=active`)).members.filter((m) => m.role === 'student');
  const extStatus = statusLine();
  const who = field('Student', { tag: 'select', options: students.map((m) => [m.email, m.name ? `${m.name} (${m.email})` : m.email]) });
  const until = field('New due date', { type: 'datetime-local', value: toLocalInput(a.due_at) });
  const grant = async () => {
    if (!who.input.value || !until.input.value) throw new Error('Choose a student and a date.');
    await api(`${base}/extensions/${enc(who.input.value)}`, { method: 'PUT', body: { due_at: fromLocalInput(until.input.value) } });
    ctx.refresh(`Extension given to ${who.input.value}.`);
  };
  return [
    status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() },
      kind.el, tutor.el, openAt.el, dueAt.el, mode.el, pen.el, cut.el,
      h('div', { class: 'actions' }, actionButton('Save', save, { kind: 'primary', status }))),
    h('h2', {}, 'Extensions'),
    h('p', { class: 'muted' }, 'A student with an extension has their own due date; the late rule counts from it.'),
    extStatus,
    table([
      { label: 'Student', cell: (e) => e.email },
      { label: 'Due', cell: (e) => when(e.due_at) },
      { label: '', cell: (e) => actionButton('Remove', async () => {
        await api(`${base}/extensions/${enc(e.email)}`, { method: 'DELETE' });
        ctx.refresh(`Extension for ${e.email} removed.`);
      }, { confirm: `Remove ${e.email}'s extension?`, status: extStatus }) },
    ], a.extensions || [], { empty: 'No extensions.', rowAttrs: (e) => ({ 'data-extension': e.email }) }),
    students.length ? h('form', { class: 'inline-form', onsubmit: (e) => e.preventDefault() }, who.el, until.el,
      actionButton('Give extension', grant, { kind: 'primary', status: extStatus })) : null,
  ];
}

async function submissionsView(ctx, c, a) {
  const ch = c.course_handle;
  const aid = a.assignment_id;
  const instructor = c.your_role === 'instructor';
  const base = `${apiCourse(ch)}/assignments/${enc(aid)}`;
  const [{ submissions: all }, { members }] = await Promise.all([api(`${base}/submissions`), api(`${apiCourse(ch)}/members?status=active`)]);
  const students = members.filter((m) => m.role === 'student');
  const names = Object.fromEntries(members.map((m) => [m.email, m.name]));
  // Staff trying the assignment: graded, but never counted, accepted or released.
  const submissions = all.filter((s) => !s.staff_test);
  const tests = all.filter((s) => s.staff_test);
  const graded = submissions.filter((s) => s.total !== undefined);
  const released = graded.filter((s) => s.released);
  const toRelease = graded.filter((s) => !s.released || s.changed_since_release);
  const unreviewed = graded.filter((s) => s.grade_review === 'ai');
  const waiting = submissions.reduce((n, s) => n + (s.open_regrades || 0), 0);
  const status = statusLine();
  const log = h('pre', { class: 'log', hidden: true, 'aria-live': 'polite' });

  const run = (regrade) => async () => {
    log.hidden = false;
    log.textContent = '';
    let done = null;
    await apiStream(`${base}/grade`, { regrade }, (ev) => {
      if (ev.type === 'progress') log.textContent += `${ev.message}\n`;
      if (ev.type === 'done') done = ev;
    });
    const n = done ? done.graded.length : 0;
    const errs = done ? done.graded.filter((g) => g.errors.length).length : 0;
    ctx.refresh(`Grading finished: ${n} graded${errs ? `, ${errs} with errors (regrade them)` : ''}. Grades are not released yet.`);
  };
  const release = (on) => async () => {
    const r = await api(`${base}/grades/release`, { method: 'POST', body: { release: on } });
    const n = (r.released || r.withdrawn || []).length;
    const lms = r.lms ? (r.lms.error ? ` The LMS did not take them: ${r.lms.error}` : ' Sent to the LMS.') : '';
    ctx.refresh(on ? `${n} grades released to students.${lms}` : `${n} grades withdrawn.${lms}`);
  };

  if (a.kind === 'project') return projectSubmissions(ctx, c, a, { submissions, tests, students, names });
  const ungraded = all.filter((s) => s.total === undefined).length;
  const rows = [...submissions, ...tests];
  const accept = async () => {
    const r = await api(`${base}/grades/accept`, { method: 'POST', body: {} });
    ctx.refresh(`${plural(r.accepted.length, 'grade')} accepted.${r.with_errors.length ? ` ${r.with_errors.length} with grading errors left out: regrade those answers or set their marks.` : ''}`);
  };
  if (!a.graded) {
    return [h('p', {}, `${submissions.length} of ${plural(students.length, 'student')} submitted${staffTests(tests)}. This is practice: it is not graded.`),
      table([
        { label: 'Student', cell: (s) => [link(`${coursePath(ch)}/assignments/${enc(aid)}/submissions/${enc(s.student)}`, names[s.student] || s.student), staffBadge(s)] },
        { label: 'Attempt', cell: (s) => s.attempt, cls: 'num' },
        { label: 'Submitted', cell: (s) => [when(s.submitted_at), s.late && h('div', {}, lateBadge(s.late))] },
      ], rows, { empty: 'No submissions yet.', rowAttrs: (s) => ({ 'data-student': s.student }) })];
  }
  return [
    h('p', {}, `${submissions.length} of ${plural(students.length, 'student')} submitted · ${graded.length} graded · ${released.length} released${staffTests(tests)}`,
      waiting ? [' · ', link(`${coursePath(ch)}/regrades`, `${plural(waiting, 'regrade request')} waiting`)] : ''),
    status,
    h('div', { class: 'actions' },
      actionButton(ungraded ? `Grade ${ungraded} new submission${ungraded > 1 ? 's' : ''}` : 'Grade new submissions', run(false),
        { kind: 'primary', status }),
      all.length > ungraded && actionButton('Regrade all', run(true), { confirm: `Grade all ${all.length} again? Marks changed by staff are kept.`, status }),
      unreviewed.length > 0 && actionButton(`Accept ${plural(unreviewed.length, 'AI grade')}`, accept,
        { confirm: `Mark ${plural(unreviewed.length, 'grade')} as reviewed, as the AI graded them?`, status }),
      instructor && toRelease.length > 0 && actionButton('Release grades', release(true),
        { kind: 'primary', confirm: `Show ${plural(toRelease.length, 'grade')} to students${toRelease.some((x) => x.released) ? ' (some changed since the last release)' : ''}?`, status }),
      instructor && released.length > 0 && actionButton('Withdraw grades', release(false), { confirm: 'Hide the released grades from students?', status }),
      instructor && c.enrollment_mode === 'lti' && actionButton('Resend grades to the LMS', async () => {
        const r = await api(`${base}/grades/lms-sync`, { method: 'POST' });
        status.show(`LMS: ${JSON.stringify(r)}`);
      }, { status })),
    log,
    table([
      { label: 'Student', cell: (s) => [link(`${coursePath(ch)}/assignments/${enc(aid)}/submissions/${enc(s.student)}`, names[s.student] || s.student),
        names[s.student] && h('div', { class: 'muted small' }, s.student), staffBadge(s)] },
      { label: 'Attempt', cell: (s) => s.attempt, cls: 'num' },
      { label: 'Submitted', cell: (s) => [when(s.submitted_at), s.late && h('div', {}, lateBadge(s.late))] },
      { label: 'Grade', cell: (s) => (s.total === undefined ? (s.status === 'grading_error' ? badge('Error', 'bad') : '—') : `${fmt.int(s.total)} / ${fmt.int(s.max)}`), cls: 'num' },
      { label: 'Review', cell: (s) => [s.grade_review ? badge(...REVIEW[s.grade_review]) : '', s.open_regrades ? h('div', {}, badge(`${plural(s.open_regrades, 'regrade request')}`, 'bad')) : null] },
      { label: 'Released', cell: (s) => (s.total === undefined ? '' : s.staff_test ? h('span', { class: 'muted small' }, 'Never released')
        : s.changed_since_release ? badge('Changed since release', 'pending')
          : s.released ? badge('Released', 'ok') : badge('Not yet', 'pending')) },
    ], rows, { empty: 'No submissions yet.', rowAttrs: (s) => ({ 'data-student': s.student }) }),
  ];
}

async function conversationsView(ctx, c, a) {
  const ch = c.course_handle;
  const { threads } = await api(`${apiCourse(ch)}/assignments/${enc(a.assignment_id)}/threads`);
  const used = threads.filter((t) => t.turn_count > 0);
  return [
    h('p', {}, `${plural(new Set(used.map((t) => t.student)).size, 'student')} talked to the tutor in ${plural(used.length, 'conversation')}.`),
    table([
      { label: 'Student', cell: (t) => link(`${coursePath(ch)}/threads/${enc(t.thread_id)}`, t.student) },
      { label: 'Question', cell: (t) => t.question_id || 'General' },
      { label: 'Messages', cell: (t) => t.turn_count, cls: 'num' },
      { label: 'Last', cell: (t) => when(t.last_turn_at) },
    ], used.sort((x, y) => String(y.last_turn_at).localeCompare(String(x.last_turn_at))), { empty: 'No conversations yet.' }),
  ];
}

async function questionsView(ctx, c, a) {
  const ch = c.course_handle;
  const instructor = c.your_role === 'instructor';
  const base = `${apiCourse(ch)}/assignments/${enc(a.assignment_id)}`;
  const status = statusLine();
  const qs = a.assignment.questions;
  return [
    status,
    h('div', { class: 'actions' },
      h('a', { class: 'button', href: `/v2${base}/notebook`, download: `${a.assignment_id}.ipynb` }, "Download the students' notebook"),
      instructor && actionButton(a.allow_agents ? "Stop allowing students' agents" : "Allow students' agents", async () => {
        await api(base, { method: 'PATCH', body: { allow_agents: !a.allow_agents } });
        ctx.refresh(a.allow_agents ? "Students' own agents are no longer allowed." : "Students' own agents are allowed.");
      }, { status })),
    h('p', { class: 'muted' }, a.allow_agents ? "Students may use their own AI agents (through MCP) on this assignment." : "Students' own AI agents are not allowed on this assignment."),
    a.assignment.preamble && prose(a.assignment.preamble),
    qs.map((q) => h('section', { class: 'box question', 'data-question': q.id },
      h('h3', {}, `${q.id} · ${fmt.int(q.points)} point${q.points === 1 ? '' : 's'}`, q.kind === 'code' ? ' · code' : ''),
      q.context && prose(q.context),
      prose(q.prompt),
      (q.response || (q.rubric || []).length || (q.tests || []).length) && h('details', {}, h('summary', {}, 'Solution and rubric (staff only)'),
        q.response && h('pre', {}, q.response),
        (q.rubric || []).length && h('ul', {}, q.rubric.map((r) => h('li', {}, `${r.percent}%: ${r.text}`))),
        (q.tests || []).length && h('pre', {}, q.tests.join('\n\n'))))),
  ];
}

// ------------------------------------------------------------------ one submission, one conversation

export async function submissionPage(ctx, ch, aid, student) {
  const c = await loadCourse(ctx, ch);
  if (!c || c.pending || !isStaff(c.your_role)) return null;
  const base = `${apiCourse(ch)}/assignments/${enc(aid)}`;
  let s;
  let a;
  try {
    [s, a] = await Promise.all([api(`${base}/submissions/${enc(student)}`), api(base)]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  ctx.setCrumbs([[c.course_name, coursePath(ch)], [a.title || aid, `${coursePath(ch)}/assignments/${enc(aid)}`], [student, null]]);
  const g = s.grade;
  if (a.kind === 'project') {
    return [h('h1', {}, student),
      h('p', { class: 'muted' }, `Attempt ${s.attempt} · submitted ${when(s.submitted_at)}`,
        g ? ` · ${fmt.int(g.total)} / ${fmt.int(g.max)}${g.late_penalty_percent ? ` (${fmt.int(g.raw_total)} before the ${g.late_penalty_percent}% late penalty)` : ''} · ${s.staff_test ? 'staff test' : g.released ? 'released' : 'not released'}` : ' · not marked',
        s.late ? [' ', lateBadge(s.late)] : null),
      staffNote(s),
      projectSubmission(ctx, c, a, s),
      (s.regrade_requests || []).length > 0 && [h('h2', {}, 'Regrade requests'),
        a.parts.map((p) => { const r = staffRequests(ctx, c, s, p.id); return r && [h('h3', {}, p.title), r]; })],
      g && historyTable(s.audit)];
  }
  const status = statusLine();
  const regradeAll = async () => {
    let done = null;
    await apiStream(`${base}/grade`, { students: [student], regrade: true }, (ev) => { if (ev.type === 'done') done = ev; });
    const r = done && done.graded[0];
    ctx.refresh(r ? `Regraded: ${fmt.int(r.total)} / ${fmt.int(r.max)}${r.errors.length ? ` (errors on ${r.errors.join(', ')})` : ''}. Marks changed by staff are kept.` : 'Not regraded.');
  };
  const acceptOne = async () => {
    await api(`${base}/grades/accept`, { method: 'POST', body: { students: [student] } });
    ctx.refresh('Grade accepted as reviewed.');
  };
  return [
    h('h1', {}, student),
    h('p', { class: 'muted' }, `Attempt ${s.attempt} · submitted ${when(s.submitted_at)}`,
      g ? ` · ${fmt.int(g.total)} / ${fmt.int(g.max)}${g.late_penalty_percent ? ` (${fmt.int(g.raw_total)} before the ${g.late_penalty_percent}% late penalty)` : ''} · ${s.staff_test ? 'staff test' : g.released ? 'released' : 'not released'}` : ' · not graded',
      s.late ? [' ', lateBadge(s.late)] : null, ' ',
      g && badge(...REVIEW[g.questions && Object.values(g.questions).some((x) => x.override) ? 'changed' : g.reviewed ? 'reviewed' : 'ai']),
      s.changed_since_release ? [' ', badge('Changed since release', 'pending')] : null),
    s.changed_since_release && s.published && h('p', { class: 'muted small' },
      `The student sees ${fmt.int(s.published.total)} / ${fmt.int(s.published.max)} until grades are released again.`),
    staffNote(s),
    status,
    a.graded && h('div', { class: 'actions' },
      actionButton(g ? 'Regrade with the AI' : 'Grade with the AI', regradeAll, { status, confirm: g ? 'Grade every answer again? Marks changed by staff are kept.' : undefined }),
      g && !s.staff_test && !g.reviewed && !Object.values(g.questions).some((x) => x.override) && actionButton('Accept the AI grade', acceptOne, { status })),
    a.assignment.questions.map((q) => {
      const r = (s.responses || {})[q.id] || {};
      const gq = g && g.questions[q.id];
      return h('section', { class: 'box question', 'data-question': q.id },
        h('h3', {}, q.id, gq ? ` · ${fmt.int(gq.marks)} / ${fmt.int(gq.max)}` : ''),
        r.text ? h('pre', {}, r.text) : h('p', { class: 'muted' }, 'No answer.'),
        r.outputs_text && [h('div', { class: 'muted small' }, 'Output'), h('pre', {}, r.outputs_text)],
        r.outputs_error && [h('div', { class: 'muted small' }, 'Error'), h('pre', {}, r.outputs_error)],
        gq && gq.feedback && [h('div', { class: 'muted small' }, 'Feedback'), prose(gq.feedback)],
        gq && gq.error && h('p', { class: 'error' }, `Grading error: ${gq.error}`),
        questionReview(ctx, ch, aid, s, q.id),
        staffRequests(ctx, c, s, q.id));
    }),
    g && historyTable(s.audit),
  ];
}

export async function threadPage(ctx, ch, tid) {
  const c = await loadCourse(ctx, ch);
  if (!c || c.pending) return null;
  const staff = isStaff(c.your_role);
  let t;
  try {
    t = await api(`/threads/${enc(tid)}`);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  if (t.course_handle !== ch) return null;
  const aPath = `${coursePath(ch)}/assignments/${enc(t.assignment_id)}`;
  const topic = t.question_id ? `Question ${t.question_id}` : 'General';
  ctx.setCrumbs([[c.course_name, coursePath(ch)], [t.assignment_id, staff ? `${aPath}/conversations` : aPath],
    [staff ? t.student : topic, null]]);
  return [
    h('h1', {}, staff ? t.student : `${topic}: your conversation with the tutor`),
    h('p', { class: 'muted' }, `${t.assignment_id} · ${t.question_id ? `question ${t.question_id}` : 'general'} · ${t.turn_count} messages`),
    t.turns.length ? h('div', { class: 'thread' }, t.turns.map((turn) => h('div', { class: `turn ${turn.role}` },
      h('div', { class: 'muted small' }, turn.role === 'student' ? (staff ? 'Student' : 'You') : 'Tutor', ' · ', when(turn.created_at),
        turn.model ? ` · ${turn.model}` : ''),
      turn.role === 'student' ? h('p', { class: 'pre-wrap' }, turn.text) : prose(turn.text),
      (turn.attachments || []).length > 0 && h('div', { class: 'muted small' }, `Attached: ${turn.attachments.map((x) => x.name || x.kind).join(', ')}`),
      turn.assessment && h('details', {}, h('summary', {}, 'Progress note'), h('pre', {}, typeof turn.assessment === 'string' ? turn.assessment : JSON.stringify(turn.assessment, null, 2))))))
      : h('p', { class: 'muted' }, 'No messages yet.'),
    !staff && composer(ctx, tid),
  ];
}
