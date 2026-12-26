// The answers for requests and moments that go wrong: input just past a limit,
// a database that no longer responds, and a fault the code did not expect.
// The last two tests break the database, so this file has its own app.
import test, { before, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';

import { bootTestApp, createSecret, reveal } from './helpers.js';

const JSON_LIMIT = 64 * 1024;
const FORM_LIMIT = 128 * 1024;

let app;

before(async () => {
  app = await bootTestApp();
});

beforeEach(() => {
  app.db.db.prepare('DELETE FROM rate_limits').run();
});

after(async () => {
  await app.close();
});

test('a passphrase of 200 characters is accepted, and one more is refused', async () => {
  const longest = await createSecret(app, 'long passphrase', { passphrase: 'p'.repeat(200) });
  assert.equal(longest.status, 201);
  assert.equal((await reveal(app, longest.body.token, 'p'.repeat(200))).status, 200);

  const stored = app.db.countAll();
  const { status, body } = await createSecret(app, 'too long', { passphrase: 'p'.repeat(201) });
  assert.equal(status, 400);
  assert.match(body.error, /passphrase is too long/i);
  assert.equal(app.db.countAll(), stored, 'nothing was stored');
});

test('a JSON body is read up to exactly 64 KB', async () => {
  const post = (bytes) =>
    fetch(app.url('/api/secrets'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"message":"padded"}'.padEnd(bytes)
    });

  assert.equal((await post(JSON_LIMIT)).status, 201);

  const refused = await post(JSON_LIMIT + 1);
  assert.equal(refused.status, 413);
  assert.deepEqual(await refused.json(), { error: 'Could not read the request.' });
});

test('a form is read up to exactly 128 KB, and a refused reveal leaves the secret', async () => {
  const { body } = await createSecret(app, 'still here');
  const post = (bytes) =>
    fetch(app.url(`/s/${body.token}`), {
      method: 'POST',
      headers: {
        'Sec-Fetch-Site': 'same-origin',
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: 'filler='.padEnd(bytes, 'x')
    });

  const refused = await post(FORM_LIMIT + 1);
  assert.equal(refused.status, 413);
  assert.match(await refused.text(), /it is still there/);
  assert.equal(app.db.countLive(body.token), 1);

  const opened = await post(FORM_LIMIT);
  assert.equal(opened.status, 200);
  assert.match(await opened.text(), /still here/);
});

test('an unexpected fault is logged, and its details stay out of the answer', async (t) => {
  const log = t.mock.method(console, 'error', () => {});
  const token = '11111111-2222-4333-8444-555555555555';
  app.db.db.exec('DROP TABLE secrets'); // every query on it now throws

  const page = await reveal(app, token);
  const api = await fetch(app.url(`/api/secrets/${token}/reveal`), { method: 'POST' });

  assert.equal(page.status, 500);
  const html = await page.text();
  assert.match(html, /Something went wrong/);
  assert.match(html, /it may still\s+be there/, 'not reported as destroyed');
  assert.doesNotMatch(html, /no such table|SqliteError|node_modules|\.js:\d+/);

  assert.equal(api.status, 500);
  assert.deepEqual(await api.json(), { error: 'Something went wrong.' });

  const logged = log.mock.calls.map((call) => call.arguments.join(' ')).join('\n');
  assert.equal(log.mock.callCount(), 2);
  assert.match(logged, /no such table: secrets/, 'the operator can see the cause');
  assert.doesNotMatch(logged, new RegExp(token), 'without the token');
});

test('the health check fails once the database no longer answers', async () => {
  const healthy = await fetch(app.url('/healthz'));
  assert.equal(healthy.status, 200);
  assert.deepEqual(await healthy.json(), { status: 'ok' });

  app.db.db.close();

  const failing = await fetch(app.url('/healthz'));
  assert.equal(failing.status, 503);
  assert.deepEqual(await failing.json(), { status: 'error' });
});
