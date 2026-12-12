/**
 * The AI-TA side panel (ARCHITECTURE §8.1): it follows the current notebook
 * and the question of the active cell, shows that question's conversation,
 * streams the tutor's replies, and submits. Each message carries the live
 * notebook model, unsaved edits included.
 *
 * The DOM is built once; state changes update the parts they touch, so the
 * text being typed is never lost to a redraw.
 */

import { Dialog, showDialog } from '@jupyterlab/apputils';
import { NotebookPanel } from '@jupyterlab/notebook';
import { IRenderMime, IRenderMimeRegistry, MimeModel } from '@jupyterlab/rendermime';
import { ISettingRegistry } from '@jupyterlab/settingregistry';
import { Widget } from '@lumino/widgets';

import { AitaError, api, Question, Scope, Submission, Turn } from './api';
import { AUTHOR_KEY, AuthorView } from './author';
import { AuthorLink } from './authoring';
import { el } from './dom';
import {
  CellStamp,
  conversationFor,
  GENERAL,
  isStamped,
  NotebookStamp,
  questionLabel,
  stampedItems,
  Target,
  targetKey
} from './notebook';

type View = 'none' | 'message' | 'signin' | 'waiting' | 'ready' | 'server' | 'author';

/** Opens a notebook file in the main area (the student preview). */
export type OpenNotebook = (path: string, content: object) => Promise<void>;

const STREAM_RENDER_MS = 120;
const FOLLOW_MS = 250;

export class TutorPanel extends Widget {
  private nb: NotebookPanel | null = null;
  private gen = 0; // bumped on every notebook switch; late results of older ones are dropped
  private scope: Scope | null = null;
  private target: Target | null = null;
  private view: View = 'none';
  private mode: 'tutor' | 'author' = 'tutor';
  private author: AuthorView;
  private user = '';
  private questions: Question[] = [];
  private selected = GENERAL;
  private turns: Turn[] = [];
  private streaming: string | null = null;
  private busy = false;
  private grade: Submission | null = null;
  private items: Array<string | null> | null = null; // unstamped notebooks: from the server extension
  private remembered = new Map<string, string>(); // conversation last shown, per assignment
  private signinTimer = 0;
  private followTimer = 0;
  private streamTimer = 0;
  private logRenderers: IRenderMime.IRenderer[] = [];
  private gradeRenderers: IRenderMime.IRenderer[] = [];
  private regradeOpen: string | null = null;
  private regradeDraft = '';
  private streamRenderer: IRenderMime.IRenderer | null = null;

  // DOM
  private titleEl = el('div', { class: 'aita-title' });
  private scheduleEl = el('div', { class: 'aita-schedule' });
  private staffEl = el('div', { class: 'aita-staff' });
  private userEl = el('div', { class: 'aita-user' });
  private messageEl = el('div', { class: 'aita-message' });
  private errorEl = el('div', { class: 'aita-error' });
  private noticeEl = el('div', { class: 'aita-notice' });
  private signinEl = el('div', { class: 'aita-signin' });
  private chatEl = el('div', { class: 'aita-chat' });
  private selectEl = el('select', { class: 'aita-select', 'aria-label': 'Question' });
  private logEl = el('div', { class: 'aita-log', role: 'log', 'aria-live': 'polite' });
  private inputEl = el('textarea', {
    class: 'aita-input',
    rows: '3',
    placeholder: 'Ask about this question… (Enter to send, Shift+Enter for a new line)'
  });
  private askBtn = el('button', { class: 'jp-mod-styled jp-mod-accept aita-ask' }, 'Ask');
  private submitBtn = el('button', { class: 'jp-mod-styled aita-submit' }, 'Submit');
  private gradeEl = el('div', { class: 'aita-grade' });
  private serverEl = el('div', { class: 'aita-server' });

  constructor(
    private rendermime: IRenderMimeRegistry,
    private settings: ISettingRegistry.ISettings | null,
    openNotebook: OpenNotebook = async () => {
      throw new AitaError(0, 'Opening notebooks is not available here.');
    }
  ) {
    super();
    this.author = new AuthorView(rendermime, {
      openNotebook,
      setError: s => this.setError(s),
      setNotice: s => this.setNotice(s),
      signedOut: () => this.signedOut()
    });
    this.id = 'aita-panel';
    this.addClass('aita-panel');
    this.title.caption = 'AI-TA tutor';

    const refresh = el('button', { class: 'aita-linkbtn', title: 'Check for a released grade' }, 'refresh');
    refresh.onclick = () => void this.loadGrade();
    this.selectEl.onchange = () => void this.select(this.selectEl.value);
    this.askBtn.onclick = () => void this.ask();
    this.submitBtn.onclick = () => void this.submit();
    this.inputEl.addEventListener('keydown', e => {
      e.stopPropagation(); // keep notebook shortcuts out of the box
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        void this.ask();
      }
    });

    this.chatEl.append(
      el('div', { class: 'aita-row' }, this.selectEl),
      this.logEl,
      el('div', { class: 'aita-row' }, this.inputEl, this.askBtn),
      el('div', { class: 'aita-foot' }, this.submitBtn, refresh),
      this.gradeEl
    );
    this.node.append(
      el('div', { class: 'aita-head' }, this.titleEl, this.userEl),
      this.scheduleEl,
      this.staffEl,
      this.messageEl,
      this.errorEl,
      this.signinEl,
      this.serverEl,
      this.chatEl,
      this.author.node,
      this.noticeEl
    );
    this.render();
  }

  private get follow(): boolean {
    return (this.settings?.composite.followActiveCell as boolean | undefined) ?? true;
  }

  private settingsTarget(): Partial<Target> {
    const c = this.settings?.composite ?? {};
    return {
      server: (c.server as string) || undefined,
      course: (c.course as string) || undefined,
      assignment: (c.assignment as string) || undefined
    };
  }

  // -- the current notebook ------------------------------------------------------

  /** Follow *nb* (the notebook the student is working in), or nothing. */
  async setNotebook(nb: NotebookPanel | null): Promise<void> {
    if (nb === this.nb && nb !== null) {
      return;
    }
    if (this.nb) {
      this.nb.content.activeCellChanged.disconnect(this.onActiveCell, this);
      this.nb.model?.contentChanged.disconnect(this.onContent, this);
    }
    this.stopSignIn();
    const gen = ++this.gen;
    this.nb = nb;
    Object.assign(this, {
      scope: null, target: null, user: '', questions: [], turns: [], streaming: null,
      busy: false, grade: null, items: null, selected: GENERAL
    });
    this.setError('');
    this.setNotice('');
    if (!nb) {
      this.view = 'none';
      this.render();
      return;
    }
    nb.content.activeCellChanged.connect(this.onActiveCell, this);
    nb.disposed.connect(() => {
      if (this.nb === nb) {
        void this.setNotebook(null);
      }
    });
    this.view = 'message';
    this.messageEl.textContent = 'Loading…';
    this.render();
    await nb.context.ready;
    if (gen !== this.gen) {
      return;
    }
    nb.model?.contentChanged.connect(this.onContent, this);
    const metadata = ((nb.model?.getMetadata('aita') as NotebookStamp) ?? {}) as NotebookStamp;
    const link = nb.model?.getMetadata(AUTHOR_KEY) as AuthorLink | undefined;
    this.scope = { metadata, target: this.settingsTarget() };
    this.mode = 'tutor';
    if (metadata.preview) {
      this.view = 'message';
      this.messageEl.textContent =
        'A preview of what students get from AI-TA, made from your notebook. It is not uploaded; close it when you are done.';
      this.render();
      return;
    }
    if (link) {
      await this.enterAuthor(gen, link.server);  // an instructor notebook, uploaded before
      return;
    }
    try {
      const st = await api.status(this.scope);
      if (gen !== this.gen) {
        return;
      }
      if (!st.target) {
        if (!this.stamped()) {
          await this.enterAuthor(gen); // not from AI-TA: perhaps the instructor's own notebook
          return;
        }
        throw new AitaError(0, st.missing || 'This notebook does not say which assignment it is.');
      }
      this.target = st.target;
      this.user = st.user;
      if (st.signed_in) {
        await this.afterSignIn(gen);
      } else {
        this.view = 'signin';
        this.render();
      }
    } catch (e) {
      if (gen !== this.gen) {
        return;
      }
      this.view = 'message';
      this.messageEl.textContent = e instanceof AitaError ? e.message : String(e);
      this.render();
    }
  }

  private stamped(): boolean {
    const model = this.nb?.model;
    if (!model) {
      return false;
    }
    const stamps: Array<CellStamp | undefined> = [];
    for (let i = 0; i < model.cells.length; i++) {
      stamps.push(model.cells.get(i).getMetadata('aita') as CellStamp | undefined);
    }
    return isStamped(stamps);
  }

  // -- author mode (instructors) -----------------------------------------------------

  /** Find the server and sign-in for an instructor notebook, then show author mode. */
  private async enterAuthor(gen: number, server?: string): Promise<void> {
    this.mode = 'author';
    const link = (this.nb?.model?.getMetadata(AUTHOR_KEY) as AuthorLink | undefined) ?? null;
    try {
      const st = await api.authorStatus({
        server: server || this.scope?.server || undefined, metadata_author: link, target: this.settingsTarget()
      });
      if (gen !== this.gen) {
        return;
      }
      this.scope = { ...this.scope!, server: st.server };
      this.user = st.user;
      if (!st.server) {
        this.view = 'server';
        this.renderServer();
      } else if (!st.signed_in) {
        this.view = 'signin';
      } else if (!st.courses.length) {
        this.view = 'message';
        this.messageEl.textContent =
          `This notebook was not downloaded from AI-TA, and you don't teach a course on ${st.server}. ` +
          'Students: download the assignment notebook from your course page and open that one.';
      } else {
        this.view = 'author';
        this.author.load(this.nb!, st);
      }
      this.render();
    } catch (e) {
      if (gen === this.gen) {
        this.view = 'message';
        this.messageEl.textContent = e instanceof AitaError ? e.message : String(e);
        this.render();
      }
    }
  }

  private renderServer(): void {
    const input = el('input', { type: 'url', class: 'aita-url', placeholder: 'https://ai-ta.example.org' });
    const go = el('button', { class: 'jp-mod-styled jp-mod-accept' }, 'Continue');
    const submit = () => {
      const v = input.value.trim().replace(/\/+$/, '');
      if (!/^https?:\/\/\S+$/.test(v)) {
        this.setError('Give the address of the AI-TA server, starting with https://');
        return;
      }
      this.setError('');
      void this.enterAuthor(this.gen, v);
    };
    input.addEventListener('keydown', e => {
      e.stopPropagation();
      if (e.key === 'Enter') {
        submit();
      }
    });
    go.onclick = submit;
    this.serverEl.replaceChildren(
      el('p', {}, 'This notebook was not downloaded from AI-TA. Instructors: give your AI-TA server to check, preview and upload it as an assignment. Students: open the notebook you downloaded from your course page instead.'),
      el('div', { class: 'aita-row' }, input, go)
    );
  }

  private async afterSignIn(gen: number): Promise<void> {
    if (this.mode === 'author') {
      await this.enterAuthor(gen, this.scope?.server);
      return;
    }
    const scope = this.scope!;
    const [status, a] = await Promise.all([api.status(scope), api.assignment(scope)]);
    if (gen !== this.gen) {
      return;
    }
    this.user = status.user;
    this.questions = a.questions;
    this.titleEl.textContent = `AI-TA · ${this.target!.course} · ${a.title}`;
    this.scheduleEl.textContent = a.schedule || '';
    this.staffEl.textContent = a.staff_note || '';
    this.view = 'ready';
    const remembered = this.remembered.get(targetKey(this.target!));
    const fromCell = conversationFor(
      await this.itemList(),
      this.nb?.content.activeCellIndex ?? -1,
      this.questionIds()
    );
    if (gen !== this.gen) {
      return;
    }
    this.selected = (this.follow && fromCell) || remembered || GENERAL;
    this.render();
    await Promise.all([this.loadHistory(gen), this.loadGrade()]);
  }

  private questionIds(): Set<string> {
    return new Set(this.questions.map(q => q.id));
  }

  /** The item id of each cell, by position. */
  private async itemList(): Promise<Array<string | null>> {
    const model = this.nb?.model;
    if (!model) {
      return [];
    }
    const stamps: Array<CellStamp | undefined> = [];
    for (let i = 0; i < model.cells.length; i++) {
      stamps.push(model.cells.get(i).getMetadata('aita') as CellStamp | undefined);
    }
    if (isStamped(stamps)) {
      return stampedItems(stamps);
    }
    if (this.items === null || this.items.length !== stamps.length) {
      try {
        this.items = (await api.items(model.toJSON() as object)).items;
      } catch {
        this.items = stamps.map(() => null);
      }
    }
    return this.items;
  }

  private onContent(): void {
    this.items = null;
  }

  private onActiveCell(): void {
    if (this.mode === 'author') {
      this.author.updateScope();
      return;
    }
    window.clearTimeout(this.followTimer);
    this.followTimer = window.setTimeout(() => void this.followCell(), FOLLOW_MS);
  }

  private async followCell(): Promise<void> {
    if (!this.follow || this.view !== 'ready' || this.busy || !this.nb) {
      return;
    }
    const gen = this.gen;
    const qid = conversationFor(await this.itemList(), this.nb.content.activeCellIndex, this.questionIds());
    if (gen === this.gen && qid && qid !== this.selected && !this.busy) {
      await this.select(qid);
    }
  }

  // -- actions --------------------------------------------------------------------

  private async select(qid: string): Promise<void> {
    if (this.busy) {
      this.selectEl.value = this.selected;
      return;
    }
    this.selected = qid;
    if (this.target) {
      this.remembered.set(targetKey(this.target), qid);
    }
    this.turns = [];
    this.renderSelect();
    this.renderLog();
    await this.loadHistory(this.gen);
  }

  private async loadHistory(gen: number): Promise<void> {
    const qid = this.selected;
    try {
      const { turns } = await api.history(this.scope!, qid === GENERAL ? null : qid);
      if (gen === this.gen && qid === this.selected && !this.busy) {
        this.turns = turns;
        this.renderLog();
      }
    } catch (e) {
      this.fail(e);
    }
  }

  private async loadGrade(): Promise<void> {
    if (!this.scope || this.view !== 'ready') {
      return;
    }
    const gen = this.gen;
    try {
      const { submission } = await api.grade(this.scope);
      if (gen === this.gen) {
        this.grade = submission;
        this.renderGrade();
      }
    } catch (e) {
      this.fail(e);
    }
  }

  private async ask(): Promise<void> {
    const text = this.inputEl.value.trim();
    if (!text || this.busy || this.view !== 'ready' || !this.nb?.model) {
      return;
    }
    const gen = this.gen;
    const qid = this.selected;
    const notebook = this.nb.model.toJSON() as object;
    this.inputEl.value = '';
    this.setError('');
    this.setNotice('');
    this.busy = true;
    this.turns = [...this.turns, { role: 'student', text }];
    this.streaming = '';
    this.render();
    try {
      for await (const ev of api.ask(this.scope!, qid === GENERAL ? null : qid, text, notebook)) {
        if (gen !== this.gen) {
          return; // another notebook now; the server still records the reply
        }
        if (ev.type === 'delta') {
          this.streaming += String(ev.text ?? '');
          this.scheduleStreamRender();
        } else if (ev.type === 'done' && ev.notice) {
          this.setNotice(String(ev.notice));
        } else if (ev.type === 'error') {
          if (ev.status === 401) {
            this.signedOut();
          }
          this.setError(String(ev.detail || 'The tutor could not answer.'));
        }
      }
      if (gen === this.gen && this.streaming) {
        this.turns = [...this.turns, { role: 'tutor', text: this.streaming }];
      }
    } catch (e) {
      if (gen === this.gen) {
        this.inputEl.value = this.inputEl.value || text; // let them resend
        this.turns = this.turns.slice(0, -1);
        this.fail(e);
      }
    } finally {
      if (gen === this.gen) {
        this.busy = false;
        this.streaming = null;
        window.clearTimeout(this.streamTimer);
        this.render();
      }
    }
  }

  private async submit(): Promise<void> {
    if (this.busy || this.view !== 'ready' || !this.nb?.model) {
      return;
    }
    const ok = await showDialog({
      title: 'Submit for grading?',
      body:
        `This sends ${this.nb.context.path} as it is now, unsaved edits included.` +
        (this.staffEl.textContent
          ? ' You are signed in as course staff, so this is a staff test: never released or counted.'
          : ''),
      buttons: [Dialog.cancelButton(), Dialog.okButton({ label: 'Submit' })]
    });
    if (!ok.button.accept || !this.nb?.model) {
      return;
    }
    const gen = this.gen;
    this.busy = true;
    this.setError('');
    this.render();
    try {
      const r = await api.submit(this.scope!, this.nb.model.toJSON() as object);
      if (gen === this.gen) {
        const blank = r.blank ?? [];
        this.setNotice(
          `Submitted (attempt ${r.attempt}).` +
            (blank.length ? ` Unanswered: ${blank.join(', ')}.` : '') +
            (r.staff_test ? ' This is a staff test: it is never released or counted.' : '')
        );
      }
    } catch (e) {
      if (gen === this.gen) {
        this.fail(e);
      }
    } finally {
      if (gen === this.gen) {
        this.busy = false;
        this.render();
        await this.loadGrade();
      }
    }
  }

  // -- sign-in --------------------------------------------------------------------

  private async startSignIn(): Promise<void> {
    const gen = this.gen;
    this.setError('');
    try {
      const flow = await api.startSignIn(this.scope!);
      if (gen !== this.gen) {
        return;
      }
      this.view = 'waiting';
      this.renderSignIn(flow.verification_uri_complete, flow.user_code);
      this.render();
      this.pollSignIn(gen, flow.interval);
    } catch (e) {
      this.fail(e);
    }
  }

  private pollSignIn(gen: number, interval: number): void {
    this.signinTimer = window.setTimeout(async () => {
      if (gen !== this.gen || this.view !== 'waiting') {
        return;
      }
      try {
        const r = await api.pollSignIn(this.scope!);
        if (gen !== this.gen || this.view !== 'waiting') {
          return;
        }
        if (r.pending) {
          this.pollSignIn(gen, r.interval ?? interval);
        } else {
          await this.afterSignIn(gen);
        }
      } catch (e) {
        if (gen === this.gen) {
          this.view = 'signin';
          this.fail(e);
          this.render();
        }
      }
    }, Math.max(1, interval) * 1000);
  }

  private stopSignIn(): void {
    window.clearTimeout(this.signinTimer);
  }

  private async cancelSignIn(): Promise<void> {
    this.stopSignIn();
    this.view = 'signin';
    this.render();
    await api.cancelSignIn(this.scope!).catch(() => undefined);
  }

  private async connectKey(key: string): Promise<void> {
    if (!key.trim()) {
      return;
    }
    const gen = this.gen;
    this.setError('');
    try {
      await api.connectKey(this.scope!, key.trim());
      if (gen === this.gen) {
        await this.afterSignIn(gen);
      }
    } catch (e) {
      this.fail(e);
    }
  }

  private async signOut(): Promise<void> {
    await api.signOut(this.scope!).catch(() => undefined);
    this.signedOut();
  }

  private signedOut(): void {
    this.user = '';
    this.turns = [];
    this.grade = null;
    this.view = 'signin';
    this.render();
  }

  private fail(e: unknown): void {
    if (e instanceof AitaError && e.status === 401) {
      this.signedOut();
      this.setError('Your sign-in has expired. Sign in again.');
      return;
    }
    this.setError(e instanceof Error ? e.message : String(e));
  }

  // -- rendering ------------------------------------------------------------------

  private setError(s: string): void {
    this.errorEl.textContent = s;
    this.errorEl.hidden = !s;
  }

  private setNotice(s: string): void {
    this.noticeEl.textContent = s;
    this.noticeEl.hidden = !s;
  }

  private render(): void {
    const v = this.view;
    if (v === 'none') {
      this.titleEl.textContent = 'AI-TA';
      this.messageEl.textContent = 'Open a notebook from your course to talk to the tutor.';
    } else if (this.mode === 'author') {
      this.titleEl.textContent = 'AI-TA · author';
    } else if (v !== 'ready' && this.target) {
      this.titleEl.textContent = `AI-TA · ${this.target.course} · ${this.target.assignment}`;
    } else if (v !== 'ready') {
      this.titleEl.textContent = 'AI-TA';
    }
    this.messageEl.hidden = !(v === 'none' || v === 'message');
    this.scheduleEl.hidden = v !== 'ready' || !this.scheduleEl.textContent;
    this.staffEl.hidden = v !== 'ready' || !this.staffEl.textContent;
    this.signinEl.hidden = !(v === 'signin' || v === 'waiting');
    this.chatEl.hidden = v !== 'ready';
    this.serverEl.hidden = v !== 'server';
    this.author.node.hidden = v !== 'author';
    if (v === 'signin') {
      this.renderSignIn();
    }
    this.userEl.replaceChildren();
    if (this.user && (v === 'ready' || v === 'author')) {
      const out = el('button', { class: 'aita-linkbtn' }, 'sign out');
      out.onclick = () => void this.signOut();
      this.userEl.append(this.user, ' ', out);
    }
    this.selectEl.disabled = this.busy;
    this.inputEl.disabled = this.busy;
    this.askBtn.disabled = this.busy;
    this.submitBtn.disabled = this.busy;
    this.renderSelect();
    this.renderLog();
    this.renderGrade();
  }

  private renderSignIn(url?: string, code?: string): void {
    this.signinEl.replaceChildren();
    if (url) {
      const link = el(
        'a',
        { href: url, target: '_blank', rel: 'noopener noreferrer', class: 'aita-button' },
        'Open the sign-in page'
      );
      const cancel = el('button', { class: 'jp-mod-styled' }, 'Cancel');
      cancel.onclick = () => void this.cancelSignIn();
      this.signinEl.append(
        el('div', { class: 'aita-row' }, link, cancel),
        el('p', {}, 'Approve the code ', el('b', {}, code ?? ''), ' there. The panel continues by itself.')
      );
      return;
    }
    const go = el('button', { class: 'jp-mod-styled jp-mod-accept' }, 'Sign in');
    go.onclick = () => void this.startSignIn();
    const key = el('input', { type: 'text', class: 'aita-key', placeholder: 'or paste a connect key' });
    key.addEventListener('keydown', e => {
      e.stopPropagation();
      if (e.key === 'Enter') {
        void this.connectKey(key.value);
      }
    });
    const connect = el('button', { class: 'jp-mod-styled' }, 'Connect');
    connect.onclick = () => void this.connectKey(key.value);
    this.signinEl.append(
      el('p', {}, this.mode === 'author'
        ? `Sign in to ${this.scope?.server ?? 'AI-TA'} to check, preview and upload this notebook.`
        : 'Sign in to ask the tutor and to submit.'),
      go,
      el('div', { class: 'aita-row' }, key, connect)
    );
  }

  private renderSelect(): void {
    const opts = [{ id: GENERAL, label: 'General (whole assignment)' }].concat(
      this.questions.map(q => ({ id: q.id, label: questionLabel(q) }))
    );
    this.selectEl.replaceChildren(...opts.map(o => el('option', { value: o.id }, o.label)));
    this.selectEl.value = this.selected;
    this.inputEl.placeholder =
      this.selected === GENERAL
        ? 'Ask about the assignment… (Enter to send, Shift+Enter for a new line)'
        : `Ask about ${this.selected}… (Enter to send, Shift+Enter for a new line)`;
  }

  private static disposeAll(renderers: IRenderMime.IRenderer[]): void {
    for (const r of renderers.splice(0)) {
      r.dispose();
    }
  }

  private turnNode(role: string, text: string, live = false): HTMLElement {
    const body = el('div', { class: 'aita-text' });
    const node = el(
      'div',
      { class: `aita-turn aita-${role === 'student' ? 'student' : 'tutor'}` },
      el('div', { class: 'aita-who' }, role === 'student' ? 'you' : 'tutor'),
      body
    );
    if (role === 'student') {
      body.textContent = text; // the student's own words, shown as typed
    } else {
      void this.markdown(body, text || (live ? '…' : ''), this.logRenderers, live);
    }
    return node;
  }

  /** Render tutor text with JupyterLab's markdown renderer (sanitized, LaTeX typeset). */
  private async markdown(
    host: HTMLElement,
    text: string,
    bucket: IRenderMime.IRenderer[],
    live = false
  ): Promise<void> {
    const r = this.rendermime.createRenderer('text/markdown');
    bucket.push(r);
    if (live) {
      this.streamRenderer = r;
    }
    await r.renderModel(new MimeModel({ data: { 'text/markdown': text }, trusted: false }));
    if (!r.isDisposed) {
      host.replaceChildren(r.node);
      this.logEl.scrollTop = this.logEl.scrollHeight;
    }
  }

  private renderLog(): void {
    TutorPanel.disposeAll(this.logRenderers);
    this.streamRenderer = null;
    this.logEl.replaceChildren(...this.turns.map(t => this.turnNode(t.role, t.text)));
    if (this.streaming !== null) {
      const live = this.turnNode('tutor', this.streaming, true);
      live.classList.add('aita-live');
      this.logEl.append(live);
    }
    if (!this.turns.length && this.streaming === null) {
      this.logEl.append(
        el('div', { class: 'aita-empty' }, 'No messages yet. The tutor sees your notebook as it is now.')
      );
    }
    this.logEl.scrollTop = this.logEl.scrollHeight;
  }

  private scheduleStreamRender(): void {
    if (this.streamTimer) {
      return;
    }
    this.streamTimer = window.setTimeout(() => {
      this.streamTimer = 0;
      const r = this.streamRenderer;
      if (r && !r.isDisposed && this.streaming !== null) {
        void r
          .renderModel(new MimeModel({ data: { 'text/markdown': this.streaming }, trusted: false }))
          .then(() => {
            this.logEl.scrollTop = this.logEl.scrollHeight;
          });
      }
    }, STREAM_RENDER_MS);
  }

  private renderGrade(): void {
    const g = this.grade;
    TutorPanel.disposeAll(this.gradeRenderers);
    this.gradeEl.replaceChildren();
    if (!g || !g.status) {
      this.gradeEl.append(el('span', { class: 'aita-muted' }, 'Not submitted yet.'));
      return;
    }
    const grade = g.grade;
    this.gradeEl.append(
      el(
        'div',
        { class: 'aita-muted' },
        grade
          ? `Grade: ${grade.total} / ${grade.max}`
          : `Submitted (attempt ${g.attempt}); not graded yet.`
      )
    );
    if (grade?.questions) {
      const ul = el('ul', { class: 'aita-feedback' });
      for (const [qid, r] of Object.entries(grade.questions)) {
        const li = el('li', {}, el('b', {}, `${qid}: ${r.marks ?? '–'} / ${r.max ?? '–'}`));
        if (r.feedback) {
          const body = el('div', { class: 'aita-text' });
          li.append(body);
          void this.markdown(body, r.feedback, this.gradeRenderers);
        }
        const rg = this.regradeBlock(g, qid, r.marks);
        if (rg) {
          li.append(rg);
        }
        ul.append(li);
      }
      this.gradeEl.append(ul);
    }
  }

  /**
   * Under a released question: earlier regrade requests with their answers,
   * and "ask for a regrade" while one is still allowed (phase 8b).
   */
  private regradeBlock(g: Submission, qid: string, marks?: number): HTMLElement | null {
    const reqs = (g.regrade_requests ?? []).filter(r => r.question_id === qid);
    const box = el('div', { class: 'aita-regrade' });
    for (const r of reqs) {
      const what =
        r.status === 'open'
          ? 'Regrade requested; waiting for an answer.'
          : r.status === 'accepted'
            ? `Regrade accepted: ${r.marks_after} / ${r.max}` +
              (r.marks_after !== marks ? ' (shown once released).' : '.')
            : 'Regrade declined.';
      box.append(el('div', { class: 'aita-muted' }, what));
      if (r.note) {
        box.append(el('div', { class: 'aita-note' }, r.note));
      }
    }
    const allowed =
      !reqs.some(r => r.status === 'open') && reqs.length < (g.regrade_limit ?? 0);
    if (!allowed) {
      return reqs.length ? box : null;
    }
    if (this.regradeOpen !== qid) {
      const ask = el('button', { class: 'aita-linkbtn' }, 'ask for a regrade');
      ask.addEventListener('click', () => {
        this.regradeOpen = qid;
        this.regradeDraft = '';
        this.renderGrade();
      });
      box.append(ask);
      return box;
    }
    const why = el('textarea', {
      class: 'aita-regrade-input',
      rows: '2',
      placeholder: 'Why should the mark change?'
    });
    why.value = this.regradeDraft;
    why.addEventListener('input', () => {
      this.regradeDraft = why.value;
    });
    why.addEventListener('keydown', e => e.stopPropagation());
    const sendBtn = el('button', { class: 'aita-primary' }, 'Send');
    const cancel = el('button', { class: 'aita-linkbtn' }, 'cancel');
    cancel.addEventListener('click', () => {
      this.regradeOpen = null;
      this.renderGrade();
    });
    sendBtn.addEventListener('click', () => void this.sendRegrade(qid, why.value.trim()));
    box.append(why, el('div', { class: 'aita-row' }, sendBtn, cancel));
    window.setTimeout(() => why.focus(), 0);
    return box;
  }

  private async sendRegrade(qid: string, reason: string): Promise<void> {
    if (!reason || !this.scope) {
      return;
    }
    try {
      await api.regrade(this.scope, qid, reason);
      this.regradeOpen = null;
      this.regradeDraft = '';
      this.setNotice(`Regrade request on ${qid} sent. The answer appears here; press refresh to check.`);
      await this.loadGrade();
    } catch (e) {
      this.fail(e);
    }
  }

  dispose(): void {
    this.author.dispose();
    this.stopSignIn();
    window.clearTimeout(this.followTimer);
    window.clearTimeout(this.streamTimer);
    TutorPanel.disposeAll(this.logRenderers);
    TutorPanel.disposeAll(this.gradeRenderers);
    super.dispose();
  }
}
