import {
  assignmentIdFrom,
  insertionIndex,
  localToIso,
  previewPath,
  questionLine,
  uploadSummary,
  validAssignmentId
} from '../authoring';

describe('author mode helpers', () => {
  it('derives an assignment id from the notebook path', () => {
    expect(assignmentIdFrom('labs/Lab 2 – frames.ipynb')).toBe('Lab-2-frames');
    expect(assignmentIdFrom('quiz1.ipynb')).toBe('quiz1');
    expect(assignmentIdFrom('_draft.ipynb')).toBe('draft');
    expect(validAssignmentId('Lab-2-frames')).toBe(true);
    expect(validAssignmentId('-x')).toBe(false);
    expect(validAssignmentId('a b')).toBe(false);
  });

  it('puts the preview next to the notebook', () => {
    expect(previewPath('labs/lab2.ipynb')).toBe('labs/lab2-student-preview.ipynb');
    expect(previewPath('lab2.ipynb')).toBe('lab2-student-preview.ipynb');
  });

  it('turns local times into ISO times with a zone', () => {
    expect(localToIso('')).toBeNull();
    expect(localToIso('nonsense')).toBeNull();
    expect(localToIso('2027-01-20T23:59')).toBe(new Date('2027-01-20T23:59').toISOString());
  });

  it('inserts where the server said, unless the notebook changed meanwhile', () => {
    expect(insertionIndex(3, 5, 5, 0)).toBe(3);
    expect(insertionIndex(3, 5, 7, 4)).toBe(5); // cells added: after the active cell
    expect(insertionIndex(9, 9, 2, 1)).toBe(2); // clamped to the end
  });

  it('describes questions and uploads in words', () => {
    expect(questionLine({ id: '1', points: 2, kind: 'written', has_answer: true, rubric_components: 3, tests: 0 }))
      .toBe('Q1 · 2 points · rubric in 3 parts');
    expect(questionLine({ id: 'q2', points: 1, kind: 'code', has_answer: false, rubric_components: 0, tests: 2 }))
      .toBe('q2 · 1 point · code · 2 tests');
    expect(questionLine({ id: 'q3', points: 5, kind: 'written', has_answer: false, rubric_components: 0, tests: 0 }))
      .toBe('q3 · 5 points · no model answer or rubric');
    expect(uploadSummary({ id: 'lab2', course: 'Robotics', kind: 'quiz', publish: false, existing: null }))
      .toBe('This will create lab2 in Robotics as a quiz. It stays a draft that only staff see.');
    expect(uploadSummary({ id: 'lab2', course: 'Robotics', kind: 'lab', publish: false,
      existing: { version: 3, status: 'published' } }))
      .toBe('This will replace lab2 (version 3, published) in Robotics; its submissions are kept. It stays published.');
  });
});
