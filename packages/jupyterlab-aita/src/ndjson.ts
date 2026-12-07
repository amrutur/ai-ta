/**
 * Newline-delimited JSON, as the tutor's replies stream: `start`,
 * `heartbeat`, `delta {text}`, then `done` or `error {detail}`.
 * Chunks may split a line anywhere, including inside a multi-byte character.
 */

export interface StreamEvent {
  type: string;
  [key: string]: any;
}

export class NdjsonParser {
  private buffer = '';

  /** Add a chunk; return the events of every line it completed. */
  push(chunk: string): StreamEvent[] {
    this.buffer += chunk;
    const lines = this.buffer.split('\n');
    this.buffer = lines.pop() ?? '';
    return lines.flatMap(parseLine);
  }

  /** The event of a last line without a newline, if any. */
  end(): StreamEvent[] {
    const rest = this.buffer;
    this.buffer = '';
    return parseLine(rest);
  }
}

function parseLine(line: string): StreamEvent[] {
  const s = line.trim();
  if (!s) {
    return [];
  }
  try {
    const ev = JSON.parse(s);
    return ev && typeof ev === 'object' && typeof ev.type === 'string'
      ? [ev]
      : [];
  } catch {
    return [{ type: 'error', detail: 'The reply was cut off.' }];
  }
}

/** Read a streamed response body as events. */
export async function* readEvents(
  body: ReadableStream<Uint8Array>
): AsyncGenerator<StreamEvent, void, undefined> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  const parser = new NdjsonParser();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      yield* parser.push(decoder.decode(value, { stream: true }));
    }
    yield* parser.push(decoder.decode());
    yield* parser.end();
  } finally {
    reader.releaseLock();
  }
}
