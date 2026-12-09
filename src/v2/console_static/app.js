// The AI-TA console: one page per path under /console, rendered from the /v2 API.
import { api } from './api.js';
import { badge, h, link } from './dom.js';
import { assignmentPage, coursePage, joinCoursePage, newCoursePage, submissionPage, threadPage } from './course.js';
import { joinOrgPage, newOrgPage, orgPage } from './org.js';
import { platformPage } from './platform.js';
import { joinForm } from './student.js';

const main = document.getElementById('main');

const ROLE_LABEL = { instructor: 'Instructor', ta: 'Teaching assistant', student: 'Student', org_admin: 'Institution admin' };

// ---------------------------------------------------------------- routing

const routes = [
  [/^\/console\/?$/, home],
  [/^\/console\/platform(?:\/([a-z]+))?\/?$/, (tab) => platformPage(ctx, tab || undefined)],
  [/^\/console\/orgs\/new\/?$/, () => newOrgPage(ctx)],
  [/^\/console\/orgs\/([^/]+)\/join\/?$/, (o) => joinOrgPage(ctx, o)],
  [/^\/console\/orgs\/([^/]+)(?:\/([a-z]+))?\/?$/, (o, tab) => orgPage(ctx, o, tab)],
  [/^\/console\/courses\/new\/?$/, () => newCoursePage(ctx)],
  [/^\/console\/join\/([^/]+)\/?$/, (code) => joinCoursePage(ctx, code)],
  [/^\/console\/courses\/([^/]+)\/assignments\/([^/]+)\/submissions\/([^/]+)\/?$/, (ch, a, s) => submissionPage(ctx, ch, a, s)],
  [/^\/console\/courses\/([^/]+)\/assignments\/([^/]+)(?:\/([a-z]+))?\/?$/, (ch, a, tab) => assignmentPage(ctx, ch, a, tab)],
  [/^\/console\/courses\/([^/]+)\/threads\/([^/]+)\/?$/, (ch, tid) => threadPage(ctx, ch, tid)],
  [/^\/console\/courses\/([^/]+)(?:\/([a-z]+))?\/?$/, (ch, tab) => coursePage(ctx, ch, tab)],
];

let me = null;            // /v2/me, refreshed on every full page load and after changes
let flash = null;         // a message to show once, after the next render
let landed = false;       // the first page of this visit has rendered

// What page modules get: the signed-in person, breadcrumbs, and ways to move on.
const ctx = {
  get me() { return me; },
  setCrumbs,
  navigate,
  /** Re-render the current page, or go to `href`, with fresh data; then show `message`. */
  refresh(message, href) {
    flash = message || null;
    me = null;
    if (href) {
      history.pushState(null, '', href);
      return render().then(() => { window.scrollTo(0, 0); main.focus(); });
    }
    return render();
  },
};

async function render() {
  const path = location.pathname;
  const keepScroll = flash !== null;
  const y = window.scrollY;
  setCrumbs([]);
  if (!keepScroll) main.replaceChildren(h('p', { class: 'muted' }, 'Loading…'));
  try {
    if (!me) me = await api('/me');
    document.getElementById('who').textContent = me.name ? `${me.name} (${me.email})` : me.email;
    let nodes = null;
    for (const [re, view] of routes) {
      const m = path.match(re);
      if (m) {
        const params = m.slice(1).map((p) => (p === undefined ? p : decodeURIComponent(p)));
        nodes = await view(...params);
        break;
      }
    }
    const out = nodes ? [nodes].flat(Infinity).filter(Boolean) : notFound();
    if (flash) out.unshift(h('div', { class: 'flash', role: 'status' }, flash));
    flash = null;
    main.replaceChildren(...out);
    landed = true;
    if (keepScroll) window.scrollTo(0, y);
  } catch (err) {
    flash = null;
    if (err.status === 401) return;           // api() is already redirecting to sign-in
    main.replaceChildren(errorBox(err.message, () => { me = null; render(); }));
  }
}

function navigate(href) {
  history.pushState(null, '', href);
  render().then(() => { window.scrollTo(0, 0); main.focus(); });
}

document.addEventListener('click', (e) => {
  const a = e.target.closest('a[data-link]');
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  const url = new URL(a.href, location.href);
  if (url.origin !== location.origin || !url.pathname.startsWith('/console')) return;
  e.preventDefault();
  navigate(url.pathname + url.search);
});
window.addEventListener('popstate', render);

function setCrumbs(items) {
  const nav = document.getElementById('crumbs');
  const parts = [];
  items.forEach(([label, href], i) => {
    if (i) parts.push(' / ');
    parts.push(href ? link(href, label) : label);
  });
  nav.replaceChildren(...parts);
  document.title = items.length ? `${items[items.length - 1][0]} · AI-TA` : 'AI-TA';
}

// ---------------------------------------------------------------- pieces

function errorBox(message, retry) {
  return h('div', { class: 'error', role: 'alert' },
    h('p', {}, message),
    retry && h('button', { onclick: retry }, 'Try again'));
}

function notice(...children) {
  return h('div', { class: 'notice' }, ...children);
}

function section(title, cards) {
  return [h('h2', {}, title), h('div', { class: 'cards' }, cards)];
}

function card(href, title, sub, ...badges) {
  return h('a', { href, class: 'card', 'data-link': true },
    h('div', { class: 'title' }, title, ...badges),
    sub && h('div', { class: 'sub' }, sub));
}

function notFound() {
  return [h('h1', {}, 'Page not found'),
    h('p', {}, 'There is no console page at this address. ', link('/console', 'Go to your home page'), '.')];
}

// ---------------------------------------------------------------- views

function home() {
  const only = me.courses.length === 1 && me.courses[0];
  if (!landed && only && only.role === 'student' && only.status === 'active' && !me.platform_admin && !me.orgs.length) {
    // A student with one course starts on that course's page.
    const href = `/console/courses/${encodeURIComponent(only.course_handle)}`;
    history.replaceState(null, '', href);
    return coursePage(ctx, only.course_handle);
  }
  setCrumbs([]);
  const out = [h('h1', {}, me.name ? `Welcome, ${me.name.split(' ')[0]}` : 'Welcome')];

  if (me.platform_admin) {
    out.push(section('Platform', [
      card('/console/platform', 'Platform administration', 'Institutions, LMS connections, models and usage'),
    ]));
  }

  if (me.orgs.length) {
    out.push(section('Your institutions', me.orgs.map((o) => card(
      `/console/orgs/${encodeURIComponent(o.org_id)}`, o.name, ROLE_LABEL[o.role] || o.role,
      o.org_status === 'pending' && badge('Awaiting platform approval', 'pending'),
      o.org_status === 'suspended' && badge('Suspended', 'pending'),
      o.status === 'pending' && badge('Awaiting approval', 'pending'),
    ))));
  }

  const teaching = me.courses.filter((c) => c.role === 'instructor' || c.role === 'ta');
  const taking = me.courses.filter((c) => c.role === 'student');
  const courseCard = (c) => card(
    `/console/courses/${encodeURIComponent(c.course_handle)}`, c.course_name || c.course_handle,
    c.role === 'student' ? c.course_handle : `${ROLE_LABEL[c.role]} · ${c.course_handle}`,
    c.status === 'pending' && badge(c.role === 'student' ? 'Waiting for the instructor' : 'Awaiting approval', 'pending'));
  const canCreate = me.orgs.some((o) => o.status === 'active' && o.org_status === 'active');
  if (teaching.length || canCreate) {
    out.push(section('Courses you teach', [
      ...teaching.map(courseCard),
      canCreate && card('/console/courses/new', '+ New course', 'Create a course in your institution'),
    ].filter(Boolean)));
  }
  if (taking.length) out.push(section('Your courses', taking.map(courseCard)));
  if (taking.length || !me.courses.length) out.push(h('h2', {}, 'Join a course'), joinForm(ctx));

  if (!me.platform_admin && !me.orgs.length && !me.courses.length) {
    out.push(
      notice(h('p', {}, h('strong', {}, "You aren't in any course yet."))),
      notice(
        h('p', {}, h('strong', {}, 'Students: '), 'open the join link your instructor gave you, or paste it below.'),
        h('p', {}, h('strong', {}, 'Instructors: '), "ask your institution's AI-TA administrator to add you."),
        h('p', {}, h('strong', {}, 'Institutions: '), link('/console/orgs/new', 'register your institution'), ' to use AI-TA.')),
    );
  }
  return out;
}

render();
