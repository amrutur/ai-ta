import {
  conversationFor,
  GENERAL,
  isStamped,
  questionLabel,
  stampedItems
} from '../notebook';

const stamp = (item_id: string, role = 'answer') => ({ item_id, role });

describe('stamped notebooks', () => {
  // As released by AI-TA, with two cells the student added (no metadata.aita).
  const cells = [
    stamp('_preamble', 'instruction'),
    stamp('q1', 'prompt'),
    stamp('q1'),
    undefined, // scratch cell under q1
    stamp('q2', 'prompt'),
    stamp('q2'),
    null, // scratch cell under q2
    stamp('_epilogue', 'instruction')
  ];
  const questions = new Set(['q1', 'q2']);

  it('recognises a stamped notebook', () => {
    expect(isStamped(cells)).toBe(true);
    expect(isStamped([undefined, { role: 'answer' }, { item_id: '' }])).toBe(false);
  });

  it('gives unstamped cells the item above them', () => {
    expect(stampedItems(cells)).toEqual([
      '_preamble', 'q1', 'q1', 'q1', 'q2', 'q2', 'q2', '_epilogue'
    ]);
    expect(stampedItems([undefined, stamp('q1')])).toEqual([null, 'q1']);
    expect(stampedItems([{ item_id: 3 }])).toEqual(['3']);
  });

  it('maps the active cell to its question, General outside the questions', () => {
    const items = stampedItems(cells);
    expect(conversationFor(items, 3, questions)).toBe('q1');
    expect(conversationFor(items, 6, questions)).toBe('q2');
    expect(conversationFor(items, 0, questions)).toBe(GENERAL);
    expect(conversationFor(items, 7, questions)).toBe(GENERAL);
  });

  it('keeps the current conversation when the item is unknown', () => {
    const items = stampedItems(cells);
    expect(conversationFor(items, -1, questions)).toBeNull(); // no active cell
    expect(conversationFor(items, 99, questions)).toBeNull();
    expect(conversationFor([null, 'q1'], 0, questions)).toBeNull();
    // An instructor-named item that is not a question (content graph node).
    expect(conversationFor(['intro-video'], 0, questions)).toBeNull();
  });
});

describe('notebooks mapped by the server extension', () => {
  it('uses the per-position item list as given', () => {
    const items = [null, 'q1', 'q1', 'Q2a', null];
    expect(conversationFor(items, 3, new Set(['q1', 'Q2a']))).toBe('Q2a');
    expect(conversationFor(items, 4, new Set(['q1', 'Q2a']))).toBeNull();
  });
});

describe('questionLabel', () => {
  it('shows id, points and a shortened prompt', () => {
    expect(questionLabel({ id: 'q1', points: 4, prompt: 'Segment\n the   floor' })).toBe(
      'q1 (4 pts): Segment the floor'
    );
    expect(questionLabel({ id: 'q2', points: null, prompt: '' })).toBe('q2');
    const long = 'x'.repeat(80);
    expect(questionLabel({ id: 'q3', prompt: long })).toBe(`q3: ${'x'.repeat(60)}…`);
  });
});
