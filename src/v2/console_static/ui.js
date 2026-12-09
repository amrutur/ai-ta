// Shared pieces for console pages: tables, buttons that show progress and
// confirm inline, status messages and form fields.
import { h } from './dom.js';

export const fmt = {
  int: (n) => (n === null || n === undefined ? '—' : Number(n).toLocaleString()),
  date: (s) => (s ? new Date(s).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—'),
  tokens: (n) => (n === null || n === undefined ? 'Platform default' : `${Number(n).toLocaleString()} tokens`),
};

/** A table that scrolls sideways on narrow screens. columns: [{label, cell(row), cls}] */
export function table(columns, rows, { empty = 'Nothing here yet.', rowAttrs } = {}) {
  if (!rows.length) return h('p', { class: 'muted' }, empty);
  return h('div', { class: 'table-wrap' },
    h('table', {},
      h('thead', {}, h('tr', {}, columns.map((c) => h('th', { class: c.cls }, c.label)))),
      h('tbody', {}, rows.map((r) => h('tr', rowAttrs ? rowAttrs(r) : {},
        columns.map((c) => h('td', { class: c.cls, 'data-label': c.label }, c.cell(r))))))));
}

/** A live region for the result of an action. */
export function statusLine() {
  const el = h('p', { class: 'status', role: 'status', 'aria-live': 'polite' });
  el.show = (text, kind = 'ok') => {
    el.textContent = text;
    el.className = `status ${kind}`;
  };
  el.clear = () => { el.textContent = ''; el.className = 'status'; };
  return el;
}

/**
 * A button that runs an async action, disabled while it runs.
 * With `confirm`, the first click asks inline ("Approve IISc? Yes / No").
 * Errors go to `status` (a statusLine) if given, else beside the button.
 */
export function actionButton(label, action, { kind = '', confirm, status, title } = {}) {
  const btn = h('button', { type: 'button', class: kind, title }, label);
  const wrap = h('span', { class: 'action' }, btn);
  const report = status || (() => { const s = statusLine(); wrap.append(s); return s; })();

  async function run() {
    btn.disabled = true;
    report.clear?.();
    const old = btn.textContent;
    btn.textContent = `${label}…`;
    try {
      await action();
    } catch (err) {
      report.show(err.message || String(err), 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  }

  btn.addEventListener('click', () => {
    if (!confirm) return run();
    const yes = h('button', { type: 'button', class: kind || 'primary' }, 'Yes');
    const no = h('button', { type: 'button' }, 'No');
    const ask = h('span', { class: 'confirm' }, `${confirm} `, yes, ' ', no);
    btn.hidden = true;
    wrap.prepend(ask);
    no.addEventListener('click', () => { ask.remove(); btn.hidden = false; btn.focus(); });
    yes.addEventListener('click', () => { ask.remove(); btn.hidden = false; run(); });
    yes.focus();
  });
  return wrap;
}

let fieldId = 0;

/** A labelled input. Returns {el, input}. */
export function field(label, attrs = {}, hint) {
  const id = `f${++fieldId}`;
  const input = attrs.tag === 'textarea'
    ? h('textarea', { id, ...attrs, tag: undefined })
    : attrs.tag === 'select'
      ? h('select', { id, ...attrs, tag: undefined, options: undefined },
        (attrs.options || []).map(([v, t]) => h('option', { value: v }, t)))
      : h('input', { id, type: 'text', ...attrs });
  if (attrs.value !== undefined && attrs.value !== null) input.value = attrs.value;
  if (hint) input.setAttribute('aria-describedby', `${id}-hint`);
  const el = h('div', { class: 'field' },
    h('label', { for: id }, label),
    input,
    hint && h('div', { class: 'hint', id: `${id}-hint` }, hint));
  return { el, input };
}

/** Split "a, b\nc" into ["a", "b", "c"]. */
export function splitList(text) {
  return String(text || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

/** Sub-navigation tabs: [[label, href, active]] */
export function tabs(items) {
  return h('nav', { class: 'tabs', 'aria-label': 'Sections' },
    items.map(([label, href, active]) => h('a', {
      href, 'data-link': true, class: active ? 'active' : '', 'aria-current': active ? 'page' : null,
    }, label)));
}
