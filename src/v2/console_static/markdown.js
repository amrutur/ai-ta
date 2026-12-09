// A small markdown renderer for course descriptions, announcements and tutor
// replies. It builds DOM nodes and never parses HTML, so text is always text.
// Supported: headings, paragraphs, lists (- * 1.), block quotes, fenced code,
// rules, **bold**, *italic*, `code`, [links](https://…) and bare https:// links.
import { h } from './dom.js';

const SAFE_URL = /^(https?:\/\/|mailto:)/i;

export function markdown(text) {
  const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }

    const fence = line.match(/^\s*(```|~~~)/);
    if (fence) {
      const body = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence[1])) body.push(lines[i++]);
      i++;
      out.push(h('pre', {}, h('code', {}, body.join('\n'))));
      continue;
    }
    const head = line.match(/^(#{1,6})\s+(.*)$/);
    if (head) {
      // Course text sits under the page's own h1/h2, so headings start at h3.
      out.push(h(`h${Math.min(6, head[1].length + 2)}`, {}, inline(head[2].replace(/\s+#+\s*$/, ''))));
      i++;
      continue;
    }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { out.push(h('hr')); i++; continue; }
    if (/^\s*>/.test(line)) {
      const body = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) body.push(lines[i++].replace(/^\s*>\s?/, ''));
      out.push(h('blockquote', {}, markdown(body.join('\n'))));
      continue;
    }
    const item = /^\s*([-*+]|\d+[.)])\s+/;
    if (item.test(line)) {
      const ordered = /^\s*\d/.test(line);
      const items = [];
      while (i < lines.length && lines[i].trim()) {
        if (item.test(lines[i])) items.push(lines[i].replace(item, ''));
        else if (items.length) items[items.length - 1] += ` ${lines[i].trim()}`;
        i++;
      }
      out.push(h(ordered ? 'ol' : 'ul', {}, items.map((t) => h('li', {}, inline(t)))));
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,6}\s|\s*```|\s*~~~|\s*>)/.test(lines[i])
           && !(para.length && item.test(lines[i]))) para.push(lines[i++].trim());
    out.push(h('p', {}, inline(para.join(' '))));
  }
  return out;
}

// Inline spans, earliest match first.
const INLINE = [
  ['code', /`([^`]+)`/],
  ['link', /\[([^\]]+)\]\(([^)\s]+)\)/],
  ['strong', /\*\*([^*]+)\*\*|__([^_]+)__/],
  ['em', /\*([^*\s][^*]*)\*|\b_([^_\s][^_]*)_\b/],
  ['url', /\bhttps?:\/\/[^\s<>()]+[^\s<>().,;:!?'"]/],
];

export function inline(text) {
  const out = [];
  let rest = String(text);
  while (rest) {
    let best = null;
    for (const [kind, re] of INLINE) {
      const m = rest.match(re);
      if (m && (!best || m.index < best.m.index)) best = { kind, m };
    }
    if (!best) { out.push(rest); break; }
    const { kind, m } = best;
    if (m.index) out.push(rest.slice(0, m.index));
    if (kind === 'code') out.push(h('code', {}, m[1]));
    else if (kind === 'link') out.push(SAFE_URL.test(m[2]) ? anchor(m[2], inline(m[1])) : `${m[1]} (${m[2]})`);
    else if (kind === 'url') out.push(anchor(m[0], m[0]));
    else out.push(h(kind, {}, inline(m[1] ?? m[2])));
    rest = rest.slice(m.index + m[0].length);
  }
  return out;
}

function anchor(href, children) {
  return h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, children);
}
