/**
 * Which question a cell belongs to, and which AI-TA assignment a notebook
 * is for. Pure functions over plain cell data, so they run (and are tested)
 * without JupyterLab.
 *
 * Notebooks downloaded from AI-TA are *stamped*: every cell carries
 * `metadata.aita = {item_id, role, cell_id}`, where a question's cells have
 * the question id as item id and the material before the first / after the
 * last question has `_preamble` / `_epilogue`. Cells the student added have
 * no stamp and belong to the item above them (the server reads answers the
 * same way). Other notebooks (nbgrader, Otter, v1) are mapped by the Jupyter
 * server extension, which has the format readers.
 */

/** The general (whole assignment) conversation. */
export const GENERAL = '__general__';

export interface Target {
  server: string;
  course: string;
  assignment: string;
}

/** `metadata.aita` of the notebook, as the server writes it. */
export interface NotebookStamp {
  server?: string;
  course_handle?: string;
  course?: string;
  assignment_id?: string;
  assignment?: string;
  [key: string]: unknown;
}

export interface CellStamp {
  item_id?: unknown;
  role?: unknown;
}

/** True when any cell carries an AI-TA stamp. */
export function isStamped(stamps: Array<CellStamp | undefined | null>): boolean {
  return stamps.some(s => isItem(s?.item_id));
}

function isItem(v: unknown): v is string | number {
  return (typeof v === 'string' && v !== '') || typeof v === 'number';
}

/**
 * The item id of every cell from its stamp; an unstamped cell inherits the
 * item above it (null before the first stamp).
 */
export function stampedItems(
  stamps: Array<CellStamp | undefined | null>
): Array<string | null> {
  let last: string | null = null;
  return stamps.map(s => {
    if (isItem(s?.item_id)) {
      last = String(s!.item_id);
    }
    return last;
  });
}

/**
 * The conversation the panel should show for the active cell: its question,
 * General for material outside the questions, or null (keep the current
 * one) when the cell's item is unknown.
 */
export function conversationFor(
  items: Array<string | null>,
  activeIndex: number,
  questionIds: ReadonlySet<string>
): string | null {
  const item = activeIndex >= 0 ? items[activeIndex] ?? null : null;
  if (item === null) {
    return null;
  }
  if (questionIds.has(item)) {
    return item;
  }
  return item === '_preamble' || item === '_epilogue' ? GENERAL : null;
}

/** A question's label in the selector: `q2 (4 pts): Segment the floor…`. */
export function questionLabel(q: {
  id: string;
  points?: number | null;
  prompt?: string;
}): string {
  const pts = typeof q.points === 'number' ? ` (${q.points} pts)` : '';
  const prompt = (q.prompt ?? '').split(/\s+/).filter(Boolean).join(' ');
  const short = prompt.length > 60 ? `${prompt.slice(0, 60)}…` : prompt;
  return `${q.id}${pts}${short ? `: ${short}` : ''}`;
}

/** A stable key for per-assignment state in the panel. */
export function targetKey(t: Target): string {
  return `${t.server}|${t.course}|${t.assignment}`;
}
