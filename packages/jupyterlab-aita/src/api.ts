/**
 * Calls to this extension's Jupyter server routes (`<base_url>/aita/…`),
 * which talk to the AI-TA server on the panel's behalf.
 */

import { URLExt } from '@jupyterlab/coreutils';
import { ServerConnection } from '@jupyterlab/services';

import { readEvents, StreamEvent } from './ndjson';
import { AuthorLink, Course } from './authoring';
import { NotebookStamp, Target } from './notebook';

/** An error from AI-TA (or the route); `status` 401 means signed out. */
export class AitaError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message);
  }
}

/** What every request says about the assignment. */
export interface Scope {
  metadata: NotebookStamp;
  target: Partial<Target>;
  /** Author mode: the AI-TA server alone (an instructor notebook names no course yet). */
  server?: string;
}

export interface AuthorStatus {
  server: string;
  servers: string[];
  signed_in: boolean;
  user: string;
  courses: Course[];
}

export interface Question {
  id: string;
  points?: number | null;
  prompt?: string;
}

export interface Turn {
  role: 'student' | 'tutor' | string;
  text: string;
}

export interface Submission {
  status?: string;
  attempt?: number;
  submitted_at?: string;
  grade?: {
    total: number;
    max: number;
    questions?: Record<string, { marks?: number; max?: number; feedback?: string }>;
  } | null;
  regrade_requests?: RegradeRequest[];
  regrade_limit?: number;
  [key: string]: unknown;
}

export interface RegradeRequest {
  id: string;
  question_id: string;
  reason?: string;
  status: 'open' | 'accepted' | 'declined' | string;
  note?: string | null;
  max?: number | null;
  marks_after?: number | null;
}

const settings = ServerConnection.makeSettings();

function url(route: string): string {
  return URLExt.join(settings.baseUrl, 'aita', route);
}

async function post(route: string, body: object): Promise<Response> {
  try {
    return await ServerConnection.makeRequest(
      url(route),
      { method: 'POST', body: JSON.stringify(body) },
      settings
    );
  } catch (e) {
    throw new AitaError(0, `The Jupyter server did not answer: ${e}`);
  }
}

async function call<T>(route: string, body: object): Promise<T> {
  const r = await post(route, body);
  const text = await r.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { message: text };
  }
  if (!r.ok) {
    if (r.status === 404 && !data.upstream_status) {
      throw new AitaError(
        404,
        'The AI-TA server extension is not enabled. Run `jupyter server extension enable jupyterlab_aita` and restart JupyterLab.'
      );
    }
    throw new AitaError(data.upstream_status ?? r.status, data.message ?? r.statusText);
  }
  return data as T;
}

export const api = {
  status: (s: Scope) =>
    call<{ target: Target | null; signed_in: boolean; user: string; missing?: string }>('status', s),

  startSignIn: (s: Scope) =>
    call<{ verification_uri_complete: string; user_code: string; interval: number }>(
      'signin',
      { ...s, action: 'start' }
    ),
  pollSignIn: (s: Scope) =>
    call<{ pending: boolean; interval?: number; user?: string }>('signin', {
      ...s,
      action: 'poll'
    }),
  connectKey: (s: Scope, key: string) =>
    call<{ user: string }>('signin', { ...s, action: 'key', key }),
  cancelSignIn: (s: Scope) => call<object>('signin', { ...s, action: 'cancel' }),
  signOut: (s: Scope) => call<object>('signin', { ...s, action: 'signout' }),

  assignment: (s: Scope) =>
    call<{ title: string; questions: Question[]; schedule?: string; staff_note?: string }>(
      'assignment',
      s
    ),
  history: (s: Scope, questionId: string | null) =>
    call<{ turns: Turn[] }>('history', { ...s, question_id: questionId }),
  items: (notebook: object) =>
    call<{ items: Array<string | null> }>('items', { notebook }),
  submit: (s: Scope, notebook: object) =>
    call<{ attempt?: number; blank?: string[]; staff_test?: boolean }>('submit', {
      ...s,
      notebook
    }),
  grade: (s: Scope) => call<{ submission: Submission | null }>('grade', s),
  regrade: (s: Scope, questionId: string, reason: string) =>
    call<RegradeRequest>('regrade', { ...s, question_id: questionId, reason }),

  authorStatus: (body: { server?: string; metadata_author?: AuthorLink | null; target?: Partial<Target> }) =>
    call<AuthorStatus>('author/status', body),
  /** Author actions: check, preview, upload, assist (see the server extension). */
  author: <T>(body: { server: string; course: string; action: string; notebook: object; [k: string]: unknown }) =>
    call<T>('author', body),

  /** Ask the tutor; yields the reply's events as they arrive. */
  async *ask(
    s: Scope,
    questionId: string | null,
    message: string,
    notebook: object
  ): AsyncGenerator<StreamEvent, void, undefined> {
    const r = await post('ask', { ...s, question_id: questionId, message, notebook });
    if (!r.ok || !r.body) {
      const data = await r.json().catch(() => ({}));
      throw new AitaError(data.upstream_status ?? r.status, data.message ?? r.statusText);
    }
    yield* readEvents(r.body);
  }
};
