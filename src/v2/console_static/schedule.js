// Assignment kinds and dates (phase 8d), shared by the staff and student pages.
import { badge } from './dom.js';

export const KIND = { lab: 'Lab', quiz: 'Quiz', practice: 'Practice', project: 'Project' };
/** Kinds a notebook assignment can have (a project is made on its own form). */
export const NOTEBOOK_KINDS = Object.entries(KIND).filter(([k]) => k !== 'project');
export const KIND_HINT = {
  lab: 'Lab: the tutor helps, and it is graded.',
  quiz: 'Quiz: the tutor is off, and it is graded.',
  practice: 'Practice: the tutor helps, and it is not graded.',
  project: 'Project: the tutor helps, and staff mark it part by part.',
};

export function when(s) {
  return s ? new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—';
}

/** An ISO time as the value of an <input type="datetime-local"> (local time). */
export function toLocalInput(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** The value of a datetime-local input as an ISO time with a zone, or null. */
export function fromLocalInput(v) {
  return v ? new Date(v).toISOString() : null;
}

export function duration(seconds) {
  const d = Math.floor(seconds / 86400);
  const hr = Math.floor((seconds % 86400) / 3600);
  const m = Math.max(1, Math.floor((seconds % 3600) / 60));
  if (d) return `${d} day${d === 1 ? '' : 's'}${hr ? ` ${hr} h` : ''}`;
  return hr ? `${hr} h ${m} min` : `${m} min`;
}

export function kindBadge(a) {
  return badge(KIND[a.kind] || 'Lab', a.kind === 'quiz' ? 'pending' : '');
}

/** The late policy in words. */
export function lateText(p) {
  if (!p || p.mode === 'accept') return 'Late work is accepted and marked late.';
  if (p.mode === 'refuse') return 'Late work is not accepted.';
  const cut = p.cutoff_days ? ` Nothing is accepted more than ${p.cutoff_days} day${p.cutoff_days === 1 ? '' : 's'} late.` : '';
  return `Late work loses ${p.penalty_percent_per_day}% per started day.${cut}`;
}

export function lateBadge(late) {
  if (!late) return null;
  const pen = late.penalty_percent ? `, −${late.penalty_percent}%` : '';
  return badge(`Late ${duration(late.late_by_s)}${pen}`, 'pending');
}
