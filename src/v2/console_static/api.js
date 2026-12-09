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
