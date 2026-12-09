/**
 * Pure helpers for the panel's author mode (instructors): no JupyterLab
 * imports, so they run (and are tested) on their own.
 */

/** `metadata.aita_author` of an instructor notebook: where it was last uploaded. */
export interface AuthorLink {
  server?: string;
  course_handle?: string;
  assignment_id?: string;
}

export interface Course {
  course_handle: string;
  course_name: string;
}

export interface CheckResult {
  format: string | null;
  title?: string;
  questions: Array<{ id: string; points: number; kind: string; has_answer: boolean; rubric_components: number; tests: number }>;
  total_points: number;
  warnings: string[];
  existing: { title?: string; version?: number; status?: string; kind?: string } | null;
}

export interface DraftCell {
  cell_type: 'markdown' | 'code' | 'raw';
  source: string;
  metadata: Record<string, unknown>;
  outputs?: unknown[];
  execution_count?: number | null;
}

export interface DraftResult {
  task: 'draft';
  format: string;
  insert_at: number;
  cells: DraftCell[];
  explanation: string;
  check: { ok: boolean; error: string | null; new_questions: Array<{ id: string; points: number }>; warnings: string[] };
}

export interface ReviewResult {
  task: 'check';
  format: string;
  question: string | null;
  findings: string[];
  report: string;
}

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;

/** An assignment id from a notebook path: "labs/Lab 2 – frames.ipynb" -> "Lab-2-frames". */
export function assignmentIdFrom(path: string): string {
  const base = (path.split('/').pop() || '').replace(/\.ipynb$/i, '');
  return base
    .normalize('NFKD')
    .replace(/[^A-Za-z0-9_.-]+/g, '-')
    .replace(/^[^A-Za-z0-9]+/, '')
    .replace(/-+$/, '')
    .slice(0, 100);
}

export function validAssignmentId(id: string): boolean {
  return ID_RE.test(id);
}

/** The value of an `<input type="datetime-local">` as an ISO time with a zone, or null. */
export function localToIso(v: string): string | null {
  if (!v) {
    return null;
  }
  const d = new Date(v);
  return isNaN(d.getTime()) ? null : d.toISOString();
}

/** The path of the student preview next to the instructor notebook. */
export function previewPath(path: string): string {
  const slash = path.lastIndexOf('/');
  const dir = slash >= 0 ? path.slice(0, slash + 1) : '';
  const stem = path.slice(slash + 1).replace(/\.ipynb$/i, '');
  return `${dir}${stem}-student-preview.ipynb`;
}

/**
 * Where to insert accepted draft cells: where the server said, unless the
 * notebook changed length since the request, then after the active cell.
 */
export function insertionIndex(insertAt: number, cellsAtRequest: number, cellsNow: number, activeNow: number): number {
  const at = cellsNow === cellsAtRequest ? insertAt : activeNow + 1;
  return Math.max(0, Math.min(at, cellsNow));
}

/** One line per question, e.g. "Q1 · 2 points · rubric in 3 parts". */
export function questionLine(q: CheckResult['questions'][number]): string {
  const name = /^\d+$/.test(q.id) ? `Q${q.id}` : q.id; // AI-TA format ids are numbers
  const bits = [`${name} · ${q.points} point${q.points === 1 ? '' : 's'}`];
  if (q.kind === 'code') {
    bits.push('code');
  }
  if (q.rubric_components > 1) {
    bits.push(`rubric in ${q.rubric_components} parts`);
  } else if (!q.has_answer && !q.tests) {
    bits.push('no model answer or rubric');
  }
  if (q.tests) {
    bits.push(`${q.tests} test${q.tests === 1 ? '' : 's'}`);
  }
  return bits.join(' · ');
}

/** What an upload will do, for the confirmation. */
export function uploadSummary(o: {
  id: string;
  course: string;
  kind: string;
  publish: boolean;
  existing: CheckResult['existing'];
}): string {
  const what = o.existing
    ? `replace ${o.id} (version ${o.existing.version ?? '?'}, ${o.existing.status ?? 'draft'}) in ${o.course}; its submissions are kept`
    : `create ${o.id} in ${o.course} as a ${o.kind}`;
  const vis = o.publish ? 'Students will see it now.' : o.existing?.status === 'published' ? 'It stays published.' : 'It stays a draft that only staff see.';
  return `This will ${what}. ${vis}`;
}
