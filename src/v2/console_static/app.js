// The AI-TA console: one page per path under /console, rendered from the /v2 API.
import { api } from './api.js';
import { badge, h, link } from './dom.js';

const main = document.getElementById('main');

const ROLE_LABEL = { instructor: 'Instructor', ta: 'Teaching assistant', student: 'Student', org_admin: 'Institution admin' };

// ---------------------------------------------------------------- routing

const routes = [
  [/^\/console\/?$/, home],
  [/^\/console\/platform\/?$/, platformPage],
  [/^\/console\/orgs\/([^/]+)\/?$/, orgPage],
  [/^\/console\/courses\/([^/]+)\/?$/, coursePage],
];

let me = null;            // /v2/me, refreshed on every full page load

async function render() {
  const path = location.pathname;
  setCrumbs([]);
  main.replaceChildren(h('p', { class: 'muted' }, 'Loading…'));
  try {
    if (!me) me = await api('/me');
    document.getElementById('who').textContent = me.name ? `${me.name} (${me.email})` : me.email;
    for (const [re, view] of routes) {
      const m = path.match(re);
      if (m) {
        const params = m.slice(1).map(decodeURIComponent);
        main.replaceChildren(...[await view(...params)].flat(Infinity).filter(Boolean));
        return;
      }
    }
    main.replaceChildren(...notFound());
  } catch (err) {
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

function comingSoon(what) {
  return notice(h('p', {}, `${what} are being built and will appear here.`));
}

// ---------------------------------------------------------------- views

function home() {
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
  if (teaching.length) out.push(section('Courses you teach', teaching.map(courseCard)));
  if (taking.length) out.push(section('Your courses', taking.map(courseCard)));

  if (!me.platform_admin && !me.orgs.length && !me.courses.length) {
    out.push(
      notice(h('p', {}, h('strong', {}, "You aren't in any course yet."))),
      notice(
        h('p', {}, h('strong', {}, 'Students: '), 'open the join link your instructor gave you. You can join once you are signed in.'),
        h('p', {}, h('strong', {}, 'Instructors: '), "ask your institution's AI-TA administrator to add you."),
        h('p', {}, h('strong', {}, 'Institutions: '), 'to use AI-TA, contact the people who run this AI-TA service.')),
    );
  }
  return out;
}

function platformPage() {
  setCrumbs([['Platform', null]]);
  if (!me.platform_admin) return notFound();
  return [h('h1', {}, 'Platform administration'),
    comingSoon('Institutions, platform admins, LMS connections, models and usage')];
}

function orgPage(orgId) {
  const org = me.orgs.find((o) => o.org_id === orgId);
  setCrumbs([[org ? org.name : orgId, null]]);
  if (!org && !me.platform_admin) return notFound();
  return [h('h1', {}, org ? org.name : orgId),
    comingSoon('Instructors, courses, usage and institution policies')];
}

function coursePage(ch) {
  const c = me.courses.find((x) => x.course_handle === ch);
  setCrumbs([[c ? (c.course_name || ch) : ch, null]]);
  if (!c && !me.platform_admin) return notFound();
  const staff = !c || c.role !== 'student';
  return [h('h1', {}, c ? (c.course_name || ch) : ch),
    c && c.status === 'pending'
      ? notice(h('p', {}, 'Your request to join this course is waiting for the instructor to approve it.'))
      : comingSoon(staff ? 'The course description, assignments, members and grading'
                         : 'The course description, your assignments and your grades')];
}

render();
