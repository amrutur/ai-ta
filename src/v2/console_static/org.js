// Institution pages (console step 3): register an institution, the join page
// for instructors, and the org admin's tabs (instructors, courses, usage, policies).
import { api, ApiError } from './api.js';
import { badge, h, link } from './dom.js';
import { actionButton, field, fmt, splitList, statusLine, table, tabs } from './ui.js';

const TABS = [['instructors', 'Instructors'], ['courses', 'Courses'], ['usage', 'Usage'], ['policies', 'Policies']];
const enc = encodeURIComponent;

function thisMonth() {
  const d = new Date();
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

// ------------------------------------------------------------------ register

export function newOrgPage(ctx) {
  ctx.setCrumbs([['Register an institution', null]]);
  const status = statusLine();
  const name = field('Institution name', { required: true, maxlength: 200, placeholder: 'Indian Institute of Science' });
  const slug = field('Short name', { required: true, pattern: '[a-z0-9][a-z0-9-]{0,61}[a-z0-9]', placeholder: 'iisc' },
    'Lowercase letters, digits and hyphens. It appears in course addresses and cannot be changed.');
  let slugEdited = false;
  slug.input.addEventListener('input', () => { slugEdited = true; });
  name.input.addEventListener('input', () => {
    if (!slugEdited) slug.input.value = name.input.value.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
  });
  const submit = async () => {
    if (!name.input.value.trim() || !slug.input.checkValidity() || !slug.input.value) throw new Error('Enter a name and a valid short name.');
    const org = await api('/orgs', { method: 'POST', body: { org_id: slug.input.value, name: name.input.value.trim() } });
    ctx.refresh(org.status === 'active' ? `${org.name} is registered.` : `${org.name} is registered and waits for the platform's approval.`,
      `/console/orgs/${enc(org.org_id)}`);
  };
  return [
    h('h1', {}, 'Register an institution'),
    h('p', {}, 'Register your institution to use AI-TA. You become its administrator: you add instructors and set its policies. The people who run this AI-TA service approve new institutions before they can be used.'),
    status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() }, name.el, slug.el,
      h('div', { class: 'actions' }, actionButton('Register', submit, { kind: 'primary', status }))),
  ];
}

// ------------------------------------------------------------------ join (instructors)

export async function joinOrgPage(ctx, orgId) {
  let org;
  try {
    org = await api(`/orgs/${enc(orgId)}/public`);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  ctx.setCrumbs([[org.name, null], ['Join', null]]);
  const mine = ctx.me.orgs.find((o) => o.org_id === orgId);
  const status = statusLine();
  const body = [];
  if (mine && mine.status === 'active') {
    body.push(h('p', {}, `You are already ${mine.role === 'org_admin' ? 'an administrator' : 'an instructor'} at ${org.name}. `,
      link(`/console/orgs/${enc(orgId)}`, 'Go to its page'), '.'));
  } else if (mine && mine.status === 'pending') {
    body.push(h('div', { class: 'notice' }, `Your request to join ${org.name} is waiting for its administrator.`));
  } else if (org.status !== 'active') {
    body.push(h('div', { class: 'notice' }, `${org.name} is not open yet: it is waiting for the platform's approval.`));
  } else {
    body.push(
      h('p', {}, `Ask to join ${org.name} as an instructor. Its administrator approves the request, and then you can create courses.`),
      status,
      actionButton('Ask to join', async () => {
        await api(`/orgs/${enc(orgId)}/join`, { method: 'POST' });
        ctx.refresh(`Request sent. ${org.name}'s administrator will approve it.`);
      }, { kind: 'primary', status }),
    );
  }
  return [h('h1', {}, `Join ${org.name}`), body];
}

// ------------------------------------------------------------------ org page

export async function orgPage(ctx, orgId, tab) {
  const mine = ctx.me.orgs.find((o) => o.org_id === orgId);
  const isAdmin = ctx.me.platform_admin || (mine && mine.role === 'org_admin' && mine.status === 'active');
  if (!mine && !ctx.me.platform_admin) return null;

  if (mine && mine.org_status && mine.org_status !== 'active' && !ctx.me.platform_admin) {
    ctx.setCrumbs([[mine.name, null]]);
    return [h('h1', {}, mine.name), h('div', { class: 'notice' }, mine.org_status === 'pending'
      ? 'This institution is waiting for approval by the people who run this AI-TA service. You can add instructors once it is approved.'
      : 'This institution is suspended. Contact the people who run this AI-TA service.')];
  }
  if (mine && mine.status !== 'active') {
    ctx.setCrumbs([[mine.name, null]]);
    return [h('h1', {}, mine.name), h('div', { class: 'notice' }, 'Your request to join is waiting for the institution\'s administrator.')];
  }

  const org = await api(`/orgs/${enc(orgId)}`);
  if (!isAdmin) {
    ctx.setCrumbs([[org.name, null]]);
    return [h('h1', {}, org.name), h('p', {}, 'You are an instructor here, so you can create courses in this institution.'),
      h('p', {}, link(`/console/courses/new?org=${enc(orgId)}`, 'Create a course'))];
  }
  tab = tab || 'instructors';
  const view = VIEWS[tab];
  if (!view) return null;
  ctx.setCrumbs([[org.name, `/console/orgs/${enc(orgId)}`], [TABS.find(([k]) => k === tab)[1], null]]);
  return [
    h('h1', {}, org.name),
    tabs(TABS.map(([k, l]) => [l, `/console/orgs/${enc(orgId)}/${k}`, k === tab])),
    ...[await view(ctx, org)].flat(),
  ];
}

// ------------------------------------------------------------------ instructors

const ROLE = { instructor: 'Instructor', org_admin: 'Administrator' };

function outside(email, domains) {
  if (!domains.length) return false;
  const d = email.split('@')[1] || '';
  return !domains.some((x) => d === x || d.endsWith(`.${x}`));
}

async function instructorsView(ctx, org) {
  const { members } = await api(`/orgs/${enc(org.org_id)}/members`);
  const domains = org.policies.email_domains;
  const status = statusLine();
  const base = `/orgs/${enc(org.org_id)}/members/`;
  const set = (m, body, message) => async () => {
    await api(base + enc(m.email), { method: 'PUT', body: { role: m.role, status: m.status, ...body } });
    ctx.refresh(message);
  };
  const current = members.filter((m) => m.status !== 'removed');
  const pending = current.filter((m) => m.status === 'pending');
  const active = current.filter((m) => m.status === 'active').sort((a, b) => a.email.localeCompare(b.email));

  const joinUrl = `${location.origin}/console/orgs/${enc(org.org_id)}/join`;
  const copy = h('button', { type: 'button', onclick: async (e) => {
    try { await navigator.clipboard.writeText(joinUrl); e.target.textContent = 'Copied'; } catch { e.target.textContent = 'Select and copy the link'; }
  } }, 'Copy');

  const email = field('E-mail', { type: 'email', required: true, autocomplete: 'off', placeholder: 'name@iisc.ac.in' });
  const role = field('Role', { tag: 'select', options: [['instructor', 'Instructor'], ['org_admin', 'Administrator']] });
  const add = async () => {
    const e = email.input.value.trim().toLowerCase();
    if (!e || !email.input.checkValidity()) throw new Error('Enter a valid e-mail address.');
    await api(base + enc(e), { method: 'PUT', body: { role: role.input.value, status: 'active' } });
    ctx.refresh(`${e} added as ${ROLE[role.input.value].toLowerCase()}.`);
  };

  const who = (m) => [h('div', {}, m.email), outside(m.email, domains) && badge('Outside your domains', 'pending')];
  return [
    status,
    h('div', { class: 'box' },
      h('p', {}, h('strong', {}, 'Invite instructors: '), 'send them this link. They sign in, ask to join, and you approve them here.'),
      h('div', { class: 'inline-form' }, h('code', { class: 'copyable' }, joinUrl), copy)),
    pending.length ? [h('h2', {}, 'Waiting for approval'), table([
      { label: 'Person', cell: who },
      { label: 'Asked on', cell: (m) => fmt.date(m.updated_at) },
      { label: '', cell: (m) => h('div', { class: 'actions' },
        actionButton('Approve', set(m, { status: 'active' }, `${m.email} approved.`), { kind: 'primary', status }),
        actionButton('Decline', set(m, { status: 'removed' }, `${m.email}'s request declined.`), { confirm: `Decline ${m.email}?`, status })) },
    ], pending, { rowAttrs: (m) => ({ 'data-member': m.email }) })] : null,
    h('h2', {}, 'Instructors and administrators'),
    table([
      { label: 'Person', cell: who },
      { label: 'Role', cell: (m) => ROLE[m.role] || m.role },
      { label: '', cell: (m) => (m.email === ctx.me.email ? h('span', { class: 'muted' }, 'You') : h('div', { class: 'actions' },
        m.role === 'instructor'
          ? actionButton('Make administrator', set(m, { role: 'org_admin' }, `${m.email} is now an administrator.`), { confirm: `Let ${m.email} manage this institution?`, status })
          : actionButton('Make instructor', set(m, { role: 'instructor' }, `${m.email} is now an instructor.`), { status }),
        actionButton('Remove', set(m, { status: 'removed' }, `${m.email} removed.`), { kind: 'danger', confirm: `Remove ${m.email}? They can no longer create courses here.`, status }))) },
    ], active, { empty: 'No instructors yet.', rowAttrs: (m) => ({ 'data-member': m.email }) }),
    h('h2', {}, 'Add someone directly'),
    h('form', { class: 'inline-form', onsubmit: (e) => e.preventDefault() }, email.el, role.el,
      actionButton('Add', add, { kind: 'primary', status })),
  ];
}

// ------------------------------------------------------------------ courses

async function coursesView(ctx, org) {
  const { courses } = await api(`/orgs/${enc(org.org_id)}/courses`);
  // An org admin sees every course here, but opens only those they belong to.
  const canOpen = (c) => ctx.me.platform_admin || ctx.me.courses.some((m) => m.course_handle === c.course_handle && m.status === 'active');
  const MODE = { open: 'Anyone with the link', approval: 'Instructor approves', lti: 'From the LMS' };
  return [h('p', {}, link(`/console/courses/new?org=${enc(org.org_id)}`, 'Create a course')), table([
    { label: 'Course', cell: (c) => [canOpen(c) ? link(`/console/courses/${enc(c.course_handle)}`, c.course_name) : h('div', { class: 'strong' }, c.course_name),
      h('div', { class: 'muted small' }, c.course_handle)] },
    { label: 'Term', cell: (c) => c.term_id || '—' },
    { label: 'Instructor', cell: (c) => [c.instructor_name || '', h('div', { class: 'muted small' }, c.instructor_email || '')] },
    { label: 'Enrolment', cell: (c) => MODE[c.enrollment_mode] || c.enrollment_mode },
    { label: 'Tutor', cell: (c) => (c.isactive_tutor === false ? badge('Off', 'bad') : badge('On', 'ok')) },
    { label: 'Created', cell: (c) => fmt.date(c.created_at) },
  ], courses, { empty: 'No courses yet. Instructors create them from their home page.' })];
}

// ------------------------------------------------------------------ usage

async function usageView(ctx, org) {
  const month = new URLSearchParams(location.search).get('month') || thisMonth();
  const [u, { courses }] = await Promise.all([
    api(`/orgs/${enc(org.org_id)}/usage?month=${enc(month.replace('-', ''))}`),
    api(`/orgs/${enc(org.org_id)}/courses`)]);
  const names = Object.fromEntries(courses.map((c) => [c.course_handle, c.course_name]));
  const picker = h('input', { type: 'month', value: month, 'aria-label': 'Month', onchange: (e) => {
    if (e.target.value) ctx.navigate(`/console/orgs/${enc(org.org_id)}/usage?month=${e.target.value}`);
  } });
  const pct = u.quota_tokens ? Math.min(100, Math.round(100 * u.used_tokens / u.quota_tokens)) : null;
  // Width is set through the DOM: the page's CSP blocks inline style attributes.
  const fill = (cls) => { const el = h('div', { class: cls }); el.style.width = `${pct}%`; return el; };
  const PURPOSE = { tutor: 'Tutor', assessment: 'Progress notes', grading: 'Grading', authoring: 'Authoring' };
  return [
    h('div', { class: 'inline-form' }, h('label', {}, 'Month ', picker)),
    h('div', { class: 'box' },
      h('p', {}, h('strong', {}, `${fmt.int(u.used_tokens)} tokens`), u.quota_tokens ? ` of ${fmt.int(u.quota_tokens)} this month` : ' (no monthly limit)'),
      pct !== null && h('div', { class: 'meter', role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': pct, 'aria-label': 'Share of the monthly quota used' },
        fill(`fill ${pct >= 100 ? 'bad' : pct >= 80 ? 'warn' : ''}`.trim()))),
    h('h2', {}, 'By course'),
    table([
      { label: 'Course', cell: ([ch]) => names[ch] || ch },
      { label: 'Model calls', cell: ([, v]) => fmt.int(v.calls), cls: 'num' },
      { label: 'Tokens', cell: ([, v]) => fmt.int(v.total_tokens), cls: 'num' },
    ], Object.entries(u.by_course || {}).sort((a, b) => b[1].total_tokens - a[1].total_tokens), { empty: `No model calls in ${month}.` }),
    h('h2', {}, 'By use'),
    table([
      { label: 'Use', cell: ([p]) => PURPOSE[p] || p },
      { label: 'Model calls', cell: ([, v]) => fmt.int(v.calls), cls: 'num' },
      { label: 'Tokens', cell: ([, v]) => fmt.int(v.total_tokens), cls: 'num' },
    ], Object.entries(u.by_purpose || {}), { empty: '—' }),
  ];
}

// ------------------------------------------------------------------ policies

const MEDIA_FIELDS = [
  ['max_mb', 'Largest file (MB)'], ['max_seconds', 'Longest (seconds)'], ['max_points', 'Most points'],
];
const KIND = { image: 'Image', video: 'Video', audio: 'Audio', lidar: 'LiDAR' };

async function policiesView(ctx, org) {
  const p = org.policies;
  const ceiling = org.platform_media_limits;
  const status = statusLine();
  const mode = field('Who can join a new course', { tag: 'select', value: p.course_defaults.enrollment_mode,
    options: [['approval', 'Students ask; the instructor approves'], ['open', 'Anyone with the course link']] });
  const tutor = h('input', { type: 'checkbox', id: 'pol-tutor', checked: p.course_defaults.isactive_tutor });
  const agents = h('input', { type: 'checkbox', id: 'pol-agents', checked: p.allow_student_agents });
  const domains = field('Institution e-mail domains', { value: p.email_domains.join(', '), placeholder: 'iisc.ac.in' },
    'People outside these domains are marked in the instructor list. Separate domains with commas.');

  const media = {};
  const own = p.media_limits || {};
  const kindBlock = (kind) => h('fieldset', {}, h('legend', {}, KIND[kind]),
    MEDIA_FIELDS.filter(([k]) => ceiling[kind][k] != null).map(([k, label]) => {
      const f = field(label, { type: 'number', min: 0, max: ceiling[kind][k], step: 'any', value: own[kind]?.[k] ?? '',
        placeholder: String(ceiling[kind][k]) }, `Platform limit ${fmt.int(ceiling[kind][k])}. Empty: use it.`);
      media[`${kind}.${k}`] = f.input;
      return f.el;
    }));
  const storage = field('Storage per course (GB)', { type: 'number', min: 0, max: ceiling.course_storage_gb, step: 'any',
    value: own.course_storage_gb ?? '', placeholder: String(ceiling.course_storage_gb) },
  `Platform limit ${ceiling.course_storage_gb}. Empty: use it.`);
  media.course_storage_gb = storage.input;

  const save = async () => {
    const override = {};
    for (const [path, input] of Object.entries(media)) {
      const raw = input.value.trim();
      if (raw === '') continue;
      const [a, b] = path.split('.');
      if (b) (override[a] ||= {})[b] = Number(raw); else override[a] = Number(raw);
    }
    // Types are not edited here; keep any stored restriction.
    for (const kind of Object.keys(KIND)) if (own[kind]?.types) (override[kind] ||= {}).types = own[kind].types;
    await api(`/orgs/${enc(org.org_id)}/policies`, { method: 'PUT', body: {
      course_defaults: { enrollment_mode: mode.input.value, isactive_tutor: tutor.checked },
      allow_student_agents: agents.checked,
      email_domains: splitList(domains.input.value),
      media_limits: Object.keys(override).length ? override : null,
    } });
    ctx.refresh('Policies saved.');
  };

  return [
    h('p', { class: 'muted' }, 'These apply to every course in the institution.'),
    status,
    h('form', { class: 'stack-form', onsubmit: (e) => e.preventDefault() },
      h('h2', {}, 'New courses'),
      mode.el,
      h('label', { class: 'check' }, tutor, ' Turn the tutor on in new courses'),
      h('div', { class: 'hint' }, 'Instructors can change both for their own course.'),
      h('h2', {}, 'Students'),
      h('label', { class: 'check' }, agents, " Let instructors allow students' own AI agents (through MCP) in assignments"),
      h('h2', {}, 'People'),
      domains.el,
      h('h2', {}, 'Media in notebooks and messages'),
      h('p', { class: 'muted' }, "Limits for your institution's courses. They can only be lower than the platform's."),
      storage.el,
      Object.keys(KIND).map(kindBlock),
      h('div', { class: 'actions' }, actionButton('Save policies', save, { kind: 'primary', status }))),
  ];
}

const VIEWS = { instructors: instructorsView, courses: coursesView, usage: usageView, policies: policiesView };
