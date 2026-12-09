/**
 * Author mode in a real JupyterLab, with the extension's /aita/* routes mocked
 * in the browser: an instructor's own notebook (not from AI-TA) asks for the
 * server, signs in, lists the courses they teach, checks the notebook, shows
 * a drafted question and inserts it only on Insert, opens the student
 * preview, and uploads, after which the notebook remembers its course.
 */
import { expect, test } from '@jupyterlab/galata';

const SERVER = 'https://aita.test';

const NOTEBOOK = {
  nbformat: 4,
  nbformat_minor: 5,
  metadata: { kernelspec: { name: 'python3', display_name: 'Python 3', language: 'python' } },
  cells: [
    { cell_type: 'markdown', metadata: {}, source: '# Frames' },
    { cell_type: 'markdown', metadata: {}, source: '**Q1 (2)**\nWhat is a frame?' },
    { cell_type: 'markdown', metadata: {}, source: '##Ans\nA coordinate system.' }
  ]
};

test.use({ autoGoto: false });

test('author mode checks, drafts, previews and uploads', async ({ page, tmpPath }) => {
  let signedIn = false;
  const seen: Record<string, any[]> = {};
  const json = (body: object, status = 200) => ({ status, contentType: 'application/json', body: JSON.stringify(body) });
  await page.route('**/aita/**', async route => {
    const name = new URL(route.request().url()).pathname.split('/aita/').pop()!;
    const body = route.request().postDataJSON() ?? {};
    (seen[`${name}:${body.action ?? ''}`] ??= []).push(body);
    switch (name) {
      case 'status':
        return route.fulfill(json({ target: null, signed_in: false, user: '', missing: 'Missing server, course, assignment' }));
      case 'items':
        return route.fulfill(json({ items: [null, null, null] }));
      case 'author/status':
        return route.fulfill(json({
          server: body.server ?? '', servers: [], signed_in: signedIn && !!body.server, user: signedIn ? 'prof@x.in' : '',
          courses: signedIn ? [{ course_handle: 'c1', course_name: 'Robotics' }] : []
        }));
      case 'signin':
        if (body.action === 'key' && body.key === 'good-key' && body.server === SERVER) {
          signedIn = true;
          return route.fulfill(json({ user: 'prof@x.in' }));
        }
        return route.fulfill(json({ message: 'Unknown key.', upstream_status: 400 }, 400));
      case 'author':
        if (body.action === 'check') {
          return route.fulfill(json({
            format: 'legacy', questions: [{ id: '1', points: 2, kind: 'written', has_answer: true, rubric_components: 0, tests: 0 }],
            total_points: 2, warnings: [], existing: null
          }));
        }
        if (body.action === 'assist') {
          return route.fulfill(json({
            task: 'draft', format: 'legacy', insert_at: 3, explanation: 'Added Q2 on rotations.',
            check: { ok: true, error: null, new_questions: [{ id: '2', points: 3 }], warnings: [] },
            cells: [
              { cell_type: 'markdown', metadata: {}, source: '**Q2 (3)**\nWhat is a **rotation** matrix?' },
              { cell_type: 'markdown', metadata: {}, source: '##Ans\n##50% Orthogonal. ##50% Determinant one.' }
            ]
          }));
        }
        if (body.action === 'preview') {
          return route.fulfill(json({
            questions: 1,
            notebook: {
              nbformat: 4, nbformat_minor: 5, metadata: { aita: { preview: true } },
              cells: [{ cell_type: 'markdown', metadata: { aita: { item_id: '1', role: 'prompt', cell_id: 'a' } }, source: 'What is a frame?' }]
            }
          }));
        }
        if (body.action === 'upload') {
          return route.fulfill(json({
            assignment_id: body.assignment_id, title: 'Frames', version: 1, num_questions: 2, total_points: 5,
            status: 'draft', warnings: []
          }, 201));
        }
    }
    return route.fulfill(json({ message: `unexpected ${name}` }, 500));
  });

  await page.goto();
  await page.contents.uploadContent(JSON.stringify(NOTEBOOK), 'text', `${tmpPath}/frames.ipynb`);
  await page.notebook.openByPath(`${tmpPath}/frames.ipynb`);
  await page.notebook.activate('frames.ipynb');
  await page.sidebar.openTab('aita-panel');
  const panel = page.locator('#aita-panel');

  // No server known yet: ask for it, then sign in to it.
  await expect(panel.locator('.aita-server')).toContainText('not downloaded from AI-TA');
  await panel.locator('.aita-server input').fill(`${SERVER}/`);
  await panel.getByRole('button', { name: 'Continue' }).click();
  await expect(panel.locator('.aita-signin')).toContainText(`Sign in to ${SERVER}`);
  await panel.locator('.aita-key').fill('good-key');
  await panel.getByRole('button', { name: 'Connect' }).click();
  await expect(panel.locator('.aita-title')).toHaveText('AI-TA · author');
  await expect(panel.locator('.aita-author select').first()).toHaveValue('c1');
  await expect(panel.getByLabel('Assignment id')).toHaveValue('frames');

  await panel.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(panel.locator('.aita-result').first()).toContainText('1 question · 2 points · legacy format');

  // A draft is shown, not inserted, until Insert.
  await page.notebook.selectCells(2);
  await panel.locator('.aita-author textarea').fill('A question on rotation matrices');
  await panel.getByRole('button', { name: 'Draft after this cell' }).click();
  await expect(panel.locator('.aita-draft-cell').first().locator('strong').last()).toHaveText('rotation');
  await expect(panel.locator('.aita-author')).toContainText('new question 2 (3 points)');
  expect(await page.notebook.getCellCount()).toBe(3);
  await panel.getByRole('button', { name: 'Insert 2 cells' }).click();
  await expect.poll(() => page.notebook.getCellCount()).toBe(5);
  expect(await page.notebook.getCellTextInput(3)).toContain('**Q2 (3)**');
  const assist = seen['author:assist'][0];
  expect(assist).toMatchObject({ server: SERVER, course: 'c1', task: 'draft', cell_index: 2,
    instruction: 'A question on rotation matrices' });

  await page.screenshot({ path: test.info().outputPath('author.png') });

  // Upload, after a confirmation; then the notebook remembers its course.
  await panel.getByRole('button', { name: 'Upload', exact: true }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Upload' }).click();
  await expect(panel.locator('.aita-result').first()).toContainText('Uploaded Frames (version 1');
  const up = seen['author:upload'][0];
  expect(up).toMatchObject({ assignment_id: 'frames', kind: 'lab', publish: false });
  expect(up.notebook.cells).toHaveLength(5);
  const link = await page.evaluate(() => (window as any).jupyterapp.shell.currentWidget.model.getMetadata('aita_author'));
  expect(link).toEqual({ server: SERVER, course_handle: 'c1', assignment_id: 'frames' });

  // The student preview opens next to the notebook and says what it is.
  await panel.getByRole('button', { name: 'Preview as student' }).click();
  await expect(panel.locator('.aita-error')).toBeHidden();
  await expect(page.getByRole('tab', { name: 'frames-student-preview.ipynb' })).toBeVisible();
  await expect(panel.locator('.aita-message')).toContainText('A preview of what students get');
});
