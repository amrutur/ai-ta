/**
 * Smoke test of the AI-TA side panel in a real JupyterLab, with the
 * extension's /aita/* routes mocked in the browser: the panel opens on a
 * stamped notebook, signs in with a connect key, follows the active cell to
 * its question, and renders a streamed (mocked) reply as markdown.
 */
import { expect, test } from '@jupyterlab/galata';

const META = { server: 'https://aita.test', course_handle: 'c1', assignment_id: 'hw1' };

function cell(item: string, role: string, source: string, type = 'markdown') {
  return {
    cell_type: type,
    metadata: { aita: { item_id: item, role, cell_id: `${item}-${role}` } },
    source,
    ...(type === 'code' ? { outputs: [], execution_count: null } : {})
  };
}

const NOTEBOOK = {
  nbformat: 4,
  nbformat_minor: 5,
  metadata: {
    aita: META,
    kernelspec: { name: 'python3', display_name: 'Python 3', language: 'python' }
  },
  cells: [
    cell('_preamble', 'instruction', '# Homework 1'),
    cell('q1', 'prompt', '**Q1** How many degrees of freedom?'),
    cell('q1', 'answer', 'YOUR ANSWER HERE'),
    cell('q2', 'prompt', '**Q2** Define the Jacobian.'),
    cell('q2', 'answer', 'x = 1', 'code')
  ]
};

test.use({ autoGoto: false });

test('panel signs in, follows the cell and renders a streamed reply', async ({ page, tmpPath }) => {
  let signedIn = false;
  const asked: any[] = [];
  const json = (body: object, status = 200) => ({
    status,
    contentType: 'application/json',
    body: JSON.stringify(body)
  });
  await page.route('**/aita/*', async route => {
    const name = new URL(route.request().url()).pathname.split('/').pop();
    const body = route.request().postDataJSON() ?? {};
    switch (name) {
      case 'status':
        return route.fulfill(json({
          target: { server: META.server, course: 'c1', assignment: 'hw1' },
          signed_in: signedIn,
          user: signedIn ? 's1@x.in' : ''
        }));
      case 'signin':
        if (body.action === 'key' && body.key === 'good-key') {
          signedIn = true;
          return route.fulfill(json({ user: 's1@x.in' }));
        }
        return route.fulfill(json({ message: 'Unknown key.', upstream_status: 400 }, 400));
      case 'assignment':
        return route.fulfill(json({
          title: 'Homework 1',
          questions: [
            { id: 'q1', points: 2, prompt: 'How many degrees of freedom?' },
            { id: 'q2', points: 3, prompt: 'Define the Jacobian.' }
          ]
        }));
      case 'history':
        return route.fulfill(json({
          turns: body.question_id === 'q1' ? [{ role: 'tutor', text: 'Earlier reply on q1' }] : []
        }));
      case 'grade':
        return route.fulfill(json({ submission: null }));
      case 'ask':
        asked.push(body);
        return route.fulfill({
          status: 200,
          contentType: 'application/x-ndjson',
          body: [
            { type: 'start', workspace_rev: 1 },
            { type: 'delta', text: 'Think about **rotations** ' },
            { type: 'delta', text: 'and <script>alert(1)</script>translations.' },
            { type: 'done' }
          ].map(e => JSON.stringify(e)).join('\n') + '\n'
        });
    }
    return route.fulfill(json({ message: 'unexpected' }, 500));
  });

  await page.goto();
  await page.contents.uploadContent(JSON.stringify(NOTEBOOK), 'text', `${tmpPath}/hw1.ipynb`);
  await page.notebook.openByPath(`${tmpPath}/hw1.ipynb`);
  await page.notebook.activate('hw1.ipynb');
  await page.sidebar.openTab('aita-panel');

  const panel = page.locator('#aita-panel');
  await expect(panel.locator('.aita-title')).toHaveText('AI-TA · c1 · hw1');
  await panel.locator('.aita-key').fill('bad-key');
  await panel.getByRole('button', { name: 'Connect' }).click();
  await expect(panel.locator('.aita-error')).toHaveText('Unknown key.');
  await panel.locator('.aita-key').fill('good-key');
  await panel.getByRole('button', { name: 'Connect' }).click();

  await expect(panel.locator('.aita-title')).toHaveText('AI-TA · c1 · Homework 1');
  await expect(panel.locator('.aita-user')).toContainText('s1@x.in');

  // Clicking into q1's answer cell turns the panel to q1 and its history.
  await page.notebook.selectCells(2);
  await expect(panel.locator('.aita-select')).toHaveValue('q1');
  await expect(panel.locator('.aita-log')).toContainText('Earlier reply on q1');

  // An unsaved edit in q2's answer, then a question from that cell.
  await page.notebook.setCell(4, 'code', 'x = 42  # unsaved');
  await page.notebook.selectCells(4);
  await expect(panel.locator('.aita-select')).toHaveValue('q2');
  await panel.locator('.aita-input').fill('Is my Jacobian right?');
  await panel.locator('.aita-input').press('Enter');

  const reply = panel.locator('.aita-tutor .aita-text').last();
  await expect(reply).toContainText('Think about rotations and translations.');
  await expect(reply.locator('strong')).toHaveText('rotations');
  await expect(reply.locator('script')).toHaveCount(0);
  await expect(panel.locator('.aita-student').last()).toHaveText(/Is my Jacobian right\?/);
  await expect(panel.locator('.aita-input')).toBeEnabled();

  await page.screenshot({ path: test.info().outputPath('lab.png') });

  expect(asked).toHaveLength(1);
  expect(asked[0].question_id).toBe('q2');
  expect(asked[0].metadata).toMatchObject(META);
  const sent = asked[0].notebook.cells[4].source;
  expect(Array.isArray(sent) ? sent.join('') : sent).toBe('x = 42  # unsaved');
});

test('a released grade offers a regrade request per question', async ({ page, tmpPath }) => {
  const regrades: any[] = [];
  const json = (body: object, status = 200) => ({
    status,
    contentType: 'application/json',
    body: JSON.stringify(body)
  });
  const submission = () => ({
    status: 'graded',
    attempt: 1,
    grade: {
      total: 1.5,
      max: 5,
      questions: {
        q1: { marks: 1.5, max: 2, feedback: 'Rotations missing.' },
        q2: { marks: 0, max: 3, feedback: 'No answer.' }
      }
    },
    regrade_limit: 1,
    regrade_requests: regrades.map((r, i) => ({ id: `r${i}`, status: 'open', ...r }))
  });
  await page.route('**/aita/*', async route => {
    const name = new URL(route.request().url()).pathname.split('/').pop();
    const body = route.request().postDataJSON() ?? {};
    switch (name) {
      case 'status':
        return route.fulfill(json({
          target: { server: META.server, course: 'c1', assignment: 'hw1' },
          signed_in: true,
          user: 's1@x.in'
        }));
      case 'assignment':
        return route.fulfill(json({ title: 'Homework 1', questions: [{ id: 'q1' }, { id: 'q2' }] }));
      case 'history':
        return route.fulfill(json({ turns: [] }));
      case 'grade':
        return route.fulfill(json({ submission: submission() }));
      case 'regrade':
        regrades.push({ question_id: body.question_id, reason: body.reason });
        return route.fulfill(json({ id: 'r0', status: 'open', question_id: body.question_id }));
    }
    return route.fulfill(json({ message: 'unexpected' }, 500));
  });

  await page.goto();
  await page.contents.uploadContent(JSON.stringify(NOTEBOOK), 'text', `${tmpPath}/hw1.ipynb`);
  await page.notebook.openByPath(`${tmpPath}/hw1.ipynb`);
  await page.notebook.activate('hw1.ipynb');
  await page.sidebar.openTab('aita-panel');

  const panel = page.locator('#aita-panel');
  await expect(panel.locator('.aita-grade')).toContainText('Grade: 1.5 / 5');
  const q1 = panel.locator('.aita-feedback li').first();
  await q1.getByRole('button', { name: 'ask for a regrade' }).click();
  await q1.locator('.aita-regrade-input').fill('I named the three rotations too.');
  await q1.getByRole('button', { name: 'Send' }).click();
  await expect(q1).toContainText('Regrade requested; waiting for an answer.');
  await expect(q1.getByRole('button', { name: 'ask for a regrade' })).toHaveCount(0);
  await expect(panel.locator('.aita-notice')).toContainText('Regrade request on q1 sent');
  expect(regrades).toEqual([{ question_id: 'q1', reason: 'I named the three rotations too.' }]);
});

test('the sign-in page link stands out as a button', async ({ page, tmpPath }) => {
  const SIGNIN = 'https://aita.test/v2/auth/activate?user_code=ABCD-EFGH';
  await page.route('**/aita/*', async route => {
    const name = new URL(route.request().url()).pathname.split('/').pop();
    const body = route.request().postDataJSON() ?? {};
    const json = (b: object) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(b) });
    if (name === 'status') {
      return route.fulfill(json({
        target: { server: META.server, course: 'c1', assignment: 'hw1' },
        signed_in: false,
        user: ''
      }));
    }
    if (name === 'signin' && body.action === 'start') {
      return route.fulfill(json({ verification_uri_complete: SIGNIN, user_code: 'ABCD-EFGH', interval: 60 }));
    }
    return route.fulfill(json({}));
  });

  await page.goto();
  await page.contents.uploadContent(JSON.stringify(NOTEBOOK), 'text', `${tmpPath}/hw1.ipynb`);
  await page.notebook.openByPath(`${tmpPath}/hw1.ipynb`);
  await page.notebook.activate('hw1.ipynb');
  await page.sidebar.openTab('aita-panel');

  const panel = page.locator('#aita-panel');
  await panel.getByRole('button', { name: 'Sign in' }).click();
  const link = panel.getByRole('link', { name: 'Open the sign-in page' });
  await expect(link).toHaveAttribute('href', SIGNIN);
  await expect(link).toHaveAttribute('target', '_blank');
  await expect(panel.locator('.aita-signin')).toContainText('ABCD-EFGH');
  // Filled like the accept button, not the panel's plain background.
  const [bg, panelBg] = await Promise.all([
    link.evaluate(e => getComputedStyle(e).backgroundColor),
    panel.evaluate(e => getComputedStyle(e).backgroundColor)
  ]);
  expect(bg).not.toBe(panelBg);
  expect(bg).not.toBe('rgba(0, 0, 0, 0)');
  await panel.screenshot({ path: test.info().outputPath('signin.png') });
});

test('staff signed in to a student notebook are told they make staff tests', async ({ page, tmpPath }) => {
  const NOTE = 'You are signed in as an instructor of this course. What you submit is a staff test.';
  await page.route('**/aita/*', async route => {
    const name = new URL(route.request().url()).pathname.split('/').pop();
    const json = (b: object) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(b) });
    switch (name) {
      case 'status':
        return route.fulfill(json({
          target: { server: META.server, course: 'c1', assignment: 'hw1' },
          signed_in: true,
          user: 'prof@x.in'
        }));
      case 'assignment':
        return route.fulfill(json({ title: 'Homework 1', staff_note: NOTE, questions: [{ id: 'q1', points: 2, prompt: 'DOF?' }] }));
      case 'history':
        return route.fulfill(json({ turns: [] }));
      case 'grade':
        return route.fulfill(json({ submission: null }));
      case 'submit':
        return route.fulfill(json({ attempt: 1, blank: [], staff_test: true }));
    }
    return route.fulfill(json({}));
  });

  await page.goto();
  await page.contents.uploadContent(JSON.stringify(NOTEBOOK), 'text', `${tmpPath}/hw1.ipynb`);
  await page.notebook.openByPath(`${tmpPath}/hw1.ipynb`);
  await page.notebook.activate('hw1.ipynb');
  await page.sidebar.openTab('aita-panel');

  const panel = page.locator('#aita-panel');
  await expect(panel.locator('.aita-staff')).toHaveText(NOTE);
  await panel.getByRole('button', { name: 'Submit' }).click();
  const dialog = page.locator('.jp-Dialog');
  await expect(dialog).toContainText('this is a staff test');
  await dialog.getByRole('button', { name: 'Submit' }).click();
  await expect(panel.locator('.aita-notice')).toContainText('This is a staff test');
});
