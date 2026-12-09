/**
 * Author mode of the AI-TA panel (phase 7 step 3, ARCHITECTURE §8.1, author mode): for an
 * instructor working on their own (source) notebook. It checks how AI-TA
 * reads the notebook, opens the student version as a preview, uploads it as
 * an assignment (kind, dates, publish), and asks the authoring assistant to
 * draft cells after the selected one or to review the rubric. Drafted cells
 * are shown first and go into the notebook only when the instructor presses
 * Insert.
 */

import { Dialog, showDialog } from '@jupyterlab/apputils';
import { NotebookPanel } from '@jupyterlab/notebook';
import { IRenderMime, IRenderMimeRegistry, MimeModel } from '@jupyterlab/rendermime';

import { AitaError, api, AuthorStatus } from './api';
import {
  assignmentIdFrom,
  AuthorLink,
  CheckResult,
  DraftResult,
  insertionIndex,
  localToIso,
  previewPath,
  questionLine,
  ReviewResult,
  uploadSummary,
  validAssignmentId
} from './authoring';
import { el } from './dom';

export const AUTHOR_KEY = 'aita_author';

const KINDS: Array<[string, string]> = [
  ['lab', 'Lab: tutor on'],
  ['quiz', 'Quiz: tutor off'],
  ['practice', 'Practice: not graded']
];

export interface AuthorHost {
  /** Open a notebook file (the student preview) in the main area. */
  openNotebook(path: string, content: object): Promise<void>;
  /** The panel shows errors and notices in one place. */
  setError(s: string): void;
  setNotice(s: string): void;
  /** A 401 from AI-TA: the panel goes back to sign-in. */
  signedOut(): void;
}

/** Replace *host*'s children, skipping the nulls of optional parts. */
function fill(host: HTMLElement, ...children: Array<Node | null>): void {
  host.replaceChildren(...children.filter((c): c is Node => c !== null));
}

function field(label: string, input: HTMLElement, hint?: string): HTMLElement {
  const id = `aita-f-${Math.random().toString(36).slice(2, 9)}`;
  input.id = id;
  return el(
    'div',
    { class: 'aita-field' },
    el('label', { for: id }, label),
    input,
    hint ? el('div', { class: 'aita-hint' }, hint) : null
  );
}

export class AuthorView {
  readonly node = el('div', { class: 'aita-author' });
  private nb: NotebookPanel | null = null;
  private status: AuthorStatus | null = null;
  private busy = false;
  private draft: { result: DraftResult; cellsAtRequest: number } | null = null;
  private renderers: IRenderMime.IRenderer[] = [];

  private courseEl = el('select', { class: 'aita-input-line' });
  private idEl = el('input', { type: 'text', class: 'aita-input-line', maxlength: '100' });
  private titleInput = el('input', { type: 'text', class: 'aita-input-line', maxlength: '200', placeholder: 'From the notebook' });
  private kindEl = el('select', { class: 'aita-input-line' });
  private openEl = el('input', { type: 'datetime-local', class: 'aita-input-line' });
  private dueEl = el('input', { type: 'datetime-local', class: 'aita-input-line' });
  private publishEl = el('input', { type: 'checkbox' });
  private checkBtn = el('button', { class: 'jp-mod-styled' }, 'Check');
  private previewBtn = el('button', { class: 'jp-mod-styled' }, 'Preview as student');
  private uploadBtn = el('button', { class: 'jp-mod-styled jp-mod-accept' }, 'Upload');
  private resultEl = el('div', { class: 'aita-result', 'aria-live': 'polite' });

  private askEl = el('textarea', {
    class: 'aita-prompt',
    rows: '3',
    placeholder: 'e.g. A question on homogeneous transforms with a code answer and tests'
  });
  private draftBtn = el('button', { class: 'jp-mod-styled jp-mod-accept' }, 'Draft after this cell');
  private reviewBtn = el('button', { class: 'jp-mod-styled' }, 'Check rubric');
  private scopeEl = el('div', { class: 'aita-hint' });
  private assistEl = el('div', { class: 'aita-result', 'aria-live': 'polite' });

  constructor(
    private rendermime: IRenderMimeRegistry,
    private host: AuthorHost
  ) {
    for (const [v, t] of KINDS) {
      this.kindEl.append(el('option', { value: v }, t));
    }
    const stop = (e: Event) => e.stopPropagation(); // keep notebook shortcuts out of the inputs
    for (const i of [this.idEl, this.titleInput, this.openEl, this.dueEl, this.askEl]) {
      i.addEventListener('keydown', stop);
    }
    this.checkBtn.onclick = () => void this.run(async () => {
      await this.check();
    });
    this.previewBtn.onclick = () => void this.run(() => this.preview());
    this.uploadBtn.onclick = () => void this.run(() => this.upload());
    this.draftBtn.onclick = () => void this.run(() => this.assist('draft'));
    this.reviewBtn.onclick = () => void this.run(() => this.assist('check'));
    this.courseEl.onchange = () => this.clearResults();
    this.idEl.oninput = () => this.clearResults();

    const publishLabel = el('label', { class: 'aita-check' }, this.publishEl, ' Publish now (otherwise a draft only staff see)');
    this.node.append(
      el('h3', { class: 'aita-h' }, 'Assignment'),
      field('Course', this.courseEl),
      field('Assignment id', this.idEl, 'Uploading again with the same id replaces it and keeps its submissions.'),
      field('Title', this.titleInput),
      field('Kind', this.kindEl, 'For a new assignment; change it later in the console.'),
      field('Opens', this.openEl, 'Empty: as soon as it is published.'),
      field('Due', this.dueEl, `Your time zone (${Intl.DateTimeFormat().resolvedOptions().timeZone}). Empty: no due date.`),
      publishLabel,
      el('div', { class: 'aita-row aita-buttons' }, this.checkBtn, this.previewBtn, this.uploadBtn),
      this.resultEl,
      el('h3', { class: 'aita-h' }, 'Assistant'),
      el('p', { class: 'aita-hint' }, 'Drafts questions, model answers and rubrics in this notebook’s format, or reviews the rubric. Nothing changes in your notebook until you press Insert.'),
      this.askEl,
      this.scopeEl,
      el('div', { class: 'aita-row aita-buttons' }, this.draftBtn, this.reviewBtn),
      this.assistEl
    );
  }

  /** Show author mode for *nb*, signed in as *status*. */
  load(nb: NotebookPanel, status: AuthorStatus): void {
    this.nb = nb;
    this.status = status;
    this.draft = null;
    const link = (nb.model?.getMetadata(AUTHOR_KEY) as AuthorLink | undefined) ?? {};
    this.courseEl.replaceChildren(
      ...status.courses.map(c => el('option', { value: c.course_handle }, `${c.course_name} (${c.course_handle})`))
    );
    if (link.course_handle && status.courses.some(c => c.course_handle === link.course_handle)) {
      this.courseEl.value = link.course_handle;
    }
    this.idEl.value = link.assignment_id || assignmentIdFrom(nb.context.path);
    this.titleInput.value = '';
    this.clearResults();
    this.updateScope();
  }

  /** The selected cell changed: the assistant works after it. */
  updateScope(): void {
    const i = this.nb?.content.activeCellIndex ?? -1;
    this.scopeEl.textContent =
      i >= 0 ? `Selected: cell ${i + 1}. Drafts go after it; Check rubric reviews its question (or all questions).` : '';
  }

  private get server(): string {
    return this.status?.server ?? '';
  }

  private get course(): string {
    return this.courseEl.value;
  }

  private notebookJson(): object {
    const m = this.nb?.model;
    if (!m) {
      throw new AitaError(0, 'The notebook is not open any more.');
    }
    return m.toJSON() as object;
  }

  private clearResults(): void {
    this.resultEl.replaceChildren();
  }

  private async run(fn: () => Promise<void>): Promise<void> {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.host.setError('');
    this.host.setNotice('');
    this.setDisabled(true);
    try {
      await fn();
    } catch (e) {
      if (e instanceof AitaError && e.status === 401) {
        this.host.signedOut();
        this.host.setError('Your sign-in has expired. Sign in again.');
      } else {
        this.host.setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      this.busy = false;
      this.setDisabled(false);
    }
  }

  private setDisabled(on: boolean): void {
    for (const b of [this.checkBtn, this.previewBtn, this.uploadBtn, this.draftBtn, this.reviewBtn]) {
      b.disabled = on;
    }
  }

  private progress(host: HTMLElement, text: string): void {
    host.replaceChildren(el('div', { class: 'aita-muted aita-progress' }, text));
  }

  // -- check, preview, upload ------------------------------------------------------

  private async check(): Promise<CheckResult> {
    this.progress(this.resultEl, 'Checking…');
    const r = await api.author<CheckResult>({
      server: this.server, course: this.course, action: 'check', notebook: this.notebookJson(),
      assignment_id: this.idEl.value.trim() || null
    });
    const head = r.format
      ? `${r.questions.length} question${r.questions.length === 1 ? '' : 's'} · ${r.total_points} points · ${r.format} format`
      : 'No questions found.';
    fill(this.resultEl,
      el('div', { class: 'aita-check-head' }, head),
      r.existing
        ? el('div', { class: 'aita-muted' }, `${this.idEl.value} exists: version ${r.existing.version}, ${r.existing.status}, ${r.existing.kind}. Uploading replaces it.`)
        : null,
      el('ul', { class: 'aita-list' }, ...r.questions.map(q => el('li', {}, questionLine(q)))),
      r.warnings.length
        ? el('ul', { class: 'aita-list aita-warn' }, ...r.warnings.map(w => el('li', {}, w)))
        : null
    );
    return r;
  }

  private async preview(): Promise<void> {
    this.progress(this.resultEl, 'Building the student notebook…');
    const r = await api.author<{ notebook: object; questions: number }>({
      server: this.server, course: this.course, action: 'preview', notebook: this.notebookJson()
    });
    const path = previewPath(this.nb!.context.path);
    await this.host.openNotebook(path, r.notebook);
    fill(this.resultEl,
      el('div', { class: 'aita-muted' }, `Opened ${path}: what students get, without solutions, rubrics or tests. It is not uploaded.`)
    );
  }

  private async upload(): Promise<void> {
    const id = this.idEl.value.trim();
    if (!validAssignmentId(id)) {
      throw new AitaError(0, 'The assignment id may use letters, digits, "_", "-" and "." (up to 100).');
    }
    const checked = await this.check();
    if (!checked.format || !checked.questions.length) {
      throw new AitaError(0, 'Nothing to upload: AI-TA found no questions in this notebook.');
    }
    const openAt = localToIso(this.openEl.value);
    const dueAt = localToIso(this.dueEl.value);
    if (openAt && dueAt && dueAt <= openAt) {
      throw new AitaError(0, 'The due date must be after the open date.');
    }
    const courseName = this.courseEl.selectedOptions[0]?.textContent ?? this.course;
    const ok = await showDialog({
      title: `Upload ${id}?`,
      body: uploadSummary({ id, course: courseName, kind: this.kindEl.value, publish: this.publishEl.checked, existing: checked.existing })
        + (checked.warnings.length ? ` Check the ${checked.warnings.length} warning(s) first.` : ''),
      buttons: [Dialog.cancelButton(), Dialog.okButton({ label: 'Upload' })]
    });
    if (!ok.button.accept) {
      return;
    }
    this.progress(this.resultEl, 'Uploading…');
    const r = await api.author<{
      title: string; version: number; num_questions: number; total_points: number; status: string;
      warnings: string[]; dates_error?: string;
    }>({
      server: this.server, course: this.course, action: 'upload', notebook: this.notebookJson(),
      assignment_id: id, title: this.titleInput.value.trim() || null, kind: this.kindEl.value,
      publish: this.publishEl.checked, open_at: openAt, due_at: dueAt
    });
    // Remember where this notebook goes, so the next upload needs no choices.
    this.nb?.model?.setMetadata(AUTHOR_KEY, { server: this.server, course_handle: this.course, assignment_id: id });
    const consoleUrl = `${this.server}/console/courses/${encodeURIComponent(this.course)}/assignments/${encodeURIComponent(id)}`;
    fill(this.resultEl,
      el('div', { class: 'aita-check-head' },
        `Uploaded ${r.title} (version ${r.version}, ${r.num_questions} questions, ${r.total_points} points, ${r.status}).`),
      el('div', { class: 'aita-muted' }, 'Dates, extensions and grading are on the ',
        el('a', { href: consoleUrl, target: '_blank', rel: 'noopener noreferrer' }, 'assignment page'), ' in the web console.'),
      r.dates_error ? el('div', { class: 'aita-warn' }, `The dates were not set: ${r.dates_error}`) : null,
      r.warnings.length ? el('ul', { class: 'aita-list aita-warn' }, ...r.warnings.map(w => el('li', {}, w))) : null
    );
    this.host.setNotice('Uploaded. Save the notebook to keep its link to the course.');
  }

  // -- the assistant ---------------------------------------------------------------

  private async assist(task: 'draft' | 'check'): Promise<void> {
    const nb = this.nb!;
    const json = this.notebookJson() as { cells?: unknown[] };
    const index = nb.content.activeCellIndex;
    this.dispose();
    this.draft = null;
    this.progress(this.assistEl, task === 'draft' ? 'Drafting… (this can take a minute)' : 'Reviewing the rubric…');
    const r = await api.author<DraftResult | ReviewResult>({
      server: this.server, course: this.course, action: 'assist', notebook: json, task,
      cell_index: index >= 0 ? index : null, instruction: this.askEl.value.trim()
    });
    if (r.task === 'check') {
      this.showReview(r);
    } else {
      this.draft = { result: r, cellsAtRequest: (json.cells ?? []).length };
      this.showDraft(r);
    }
  }

  private showReview(r: ReviewResult): void {
    const body = el('div', { class: 'aita-text' });
    fill(this.assistEl,
      el('div', { class: 'aita-check-head' }, r.question ? `Review of question ${r.question}` : 'Review of every question'),
      r.findings.length ? el('ul', { class: 'aita-list aita-warn' }, ...r.findings.map(f => el('li', {}, f))) : null,
      body
    );
    void this.markdown(body, r.report);
  }

  private showDraft(r: DraftResult): void {
    const insert = el('button', { class: 'jp-mod-styled jp-mod-accept' }, `Insert ${r.cells.length} cell${r.cells.length === 1 ? '' : 's'}`);
    const discard = el('button', { class: 'jp-mod-styled' }, 'Discard');
    insert.onclick = () => this.insert();
    discard.onclick = () => {
      this.draft = null;
      this.dispose();
      this.assistEl.replaceChildren();
    };
    const c = r.check;
    const status = c.ok
      ? el('div', { class: 'aita-muted' },
        c.new_questions.length
          ? `AI-TA reads it: new question${c.new_questions.length === 1 ? '' : 's'} ${c.new_questions.map(q => `${q.id} (${q.points} points)`).join(', ')}.`
          : 'AI-TA reads it; it adds no question.')
      : el('div', { class: 'aita-warn' }, `With this draft the notebook does not parse: ${c.error}. Edit it after inserting, or draft again.`);
    const cells = r.cells.map(cell => {
      const box = el('div', { class: `aita-draft-cell aita-draft-${cell.cell_type}` },
        el('div', { class: 'aita-who' }, cell.cell_type));
      if (cell.cell_type === 'markdown') {
        const body = el('div', { class: 'aita-text' });
        box.append(body);
        void this.markdown(body, cell.source);
      } else {
        box.append(el('pre', {}, cell.source));
      }
      return box;
    });
    fill(this.assistEl,
      r.explanation ? el('div', { class: 'aita-check-head' }, r.explanation) : null,
      status,
      c.warnings.length ? el('ul', { class: 'aita-list aita-warn' }, ...c.warnings.map(w => el('li', {}, w))) : null,
      ...cells,
      el('div', { class: 'aita-row aita-buttons' }, insert, discard)
    );
  }

  private insert(): void {
    const d = this.draft;
    const model = this.nb?.model;
    if (!d || !model) {
      return;
    }
    const now = model.cells.length;
    const at = insertionIndex(d.result.insert_at, d.cellsAtRequest, now, this.nb!.content.activeCellIndex);
    model.sharedModel.insertCells(at, d.result.cells.map(c => ({ ...c })) as any);
    this.nb!.content.activeCellIndex = at;
    this.draft = null;
    this.dispose();
    fill(this.assistEl,
      el('div', { class: 'aita-muted' }, `Inserted ${d.result.cells.length} cell(s) at cell ${at + 1}. Delete them like any other cells if you change your mind.`)
    );
  }

  private async markdown(host: HTMLElement, text: string): Promise<void> {
    const r = this.rendermime.createRenderer('text/markdown');
    this.renderers.push(r);
    await r.renderModel(new MimeModel({ data: { 'text/markdown': text }, trusted: false }));
    if (!r.isDisposed) {
      host.replaceChildren(r.node);
    }
  }

  dispose(): void {
    for (const r of this.renderers.splice(0)) {
      r.dispose();
    }
  }
}
