import { NdjsonParser, readEvents, StreamEvent } from '../ndjson';

describe('NdjsonParser', () => {
  it('parses whole lines and keeps a partial one for the next chunk', () => {
    const p = new NdjsonParser();
    expect(p.push('{"type":"start","workspace_rev":3}\n{"type":"del')).toEqual([
      { type: 'start', workspace_rev: 3 }
    ]);
    expect(p.push('ta","text":"Hi"}\n')).toEqual([{ type: 'delta', text: 'Hi' }]);
    expect(p.end()).toEqual([]);
  });

  it('skips blank lines and non-events, and returns a last line without newline', () => {
    const p = new NdjsonParser();
    expect(p.push('\n\n{"no":"type"}\n  \n')).toEqual([]);
    expect(p.push('{"type":"done"}')).toEqual([]);
    expect(p.end()).toEqual([{ type: 'done' }]);
  });

  it('turns a broken line into an error event instead of throwing', () => {
    const p = new NdjsonParser();
    expect(p.push('{"type":"delta","text":"a"}\n{"type":\n')).toEqual([
      { type: 'delta', text: 'a' },
      { type: 'error', detail: 'The reply was cut off.' }
    ]);
  });
});

function streamOf(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  let i = 0;
  return new ReadableStream({
    pull(c) {
      if (i < chunks.length) {
        c.enqueue(chunks[i++]);
      } else {
        c.close();
      }
    }
  });
}

describe('readEvents', () => {
  it('reassembles events and multi-byte characters split across chunks', async () => {
    const bytes = new TextEncoder().encode(
      '{"type":"start"}\n{"type":"delta","text":"θ = π/2 ✓"}\n{"type":"done","notice":"ok"}'
    );
    // Cut every 5 bytes, which splits the 2- and 3-byte characters.
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < bytes.length; i += 5) {
      chunks.push(bytes.slice(i, i + 5));
    }
    const out: StreamEvent[] = [];
    for await (const ev of readEvents(streamOf(chunks))) {
      out.push(ev);
    }
    expect(out).toEqual([
      { type: 'start' },
      { type: 'delta', text: 'θ = π/2 ✓' },
      { type: 'done', notice: 'ok' }
    ]);
  });
});
