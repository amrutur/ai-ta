// Calls to the /v2 JSON API with the browser session.
// Writes carry X-AITA-Console, which the server requires for cookie-authenticated writes.

export class ApiError extends Error {
  constructor(status, message, detail = null) {
    super(message);
    this.status = status;
    this.detail = detail;     // the server's structured detail, when it sent one
  }
}

export function signIn() {
  const next = location.pathname + location.search;
  location.assign('/login?next=' + encodeURIComponent(next));
}

export async function api(path, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-AITA-Console'] = '1';
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch('/v2' + path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'Could not reach AI-TA. Check your connection and try again.');
  }
  if (res.status === 401) {
    signIn();
    throw new ApiError(401, 'Your session has ended. Signing you in again…');
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data && data.detail;
    const message = typeof detail === 'string' ? detail
      : Array.isArray(detail) ? detail.map((d) => d.msg.replace(/^Value error, /, '')).join('; ')
      : detail && typeof detail.message === 'string' ? detail.message
      : `Request failed (${res.status}).`;
    throw new ApiError(res.status, message, detail);
  }
  return data;
}

/** A multipart POST (a form with files), answered with JSON. */
export async function apiForm(path, form) {
  let res;
  try {
    res = await fetch('/v2' + path, {
      method: 'POST', headers: { Accept: 'application/json', 'X-AITA-Console': '1' }, credentials: 'same-origin', body: form,
    });
  } catch {
    throw new ApiError(0, 'Could not reach AI-TA. Check your connection and try again.');
  }
  if (res.status === 401) {
    signIn();
    throw new ApiError(401, 'Your session has ended. Signing you in again…');
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data && data.detail;
    throw new ApiError(res.status, typeof detail === 'string' ? detail
      : Array.isArray(detail) ? detail.map((d) => d.msg).join('; ') : `Request failed (${res.status}).`, detail);
  }
  return data;
}

/**
 * A POST whose answer is NDJSON (one JSON object per line), such as a grading run.
 * Calls onEvent for each object as it arrives.
 */
export async function apiStream(path, body, onEvent) {
  let res;
  try {
    res = await fetch('/v2' + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/x-ndjson', 'X-AITA-Console': '1' },
      credentials: 'same-origin',
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'Could not reach AI-TA. Check your connection and try again.');
  }
  if (res.status === 401) {
    signIn();
    throw new ApiError(401, 'Your session has ended. Signing you in again…');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => null);
    const detail = data && data.detail;
    throw new ApiError(res.status, typeof detail === 'string' ? detail : `Request failed (${res.status}).`, detail);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    buf += decoder.decode(value || new Uint8Array(), { stream: !done });
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (line) onEvent(JSON.parse(line));
    }
    if (done) break;
  }
  if (buf.trim()) onEvent(JSON.parse(buf));
}
