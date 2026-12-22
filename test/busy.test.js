// What happens when more passphrases arrive than the server can check: the
// scrypt queue is bounded, a request beyond it is turned away with 503 and
// Retry-After, and nothing it touched is used up. One derivation at a time
// and one waiting, so the queue fills with three requests.
//
// Timing is made deterministic by occupying every thread of libuv's pool
// (this process's, which the app shares) with a long PBKDF2 job: scrypt
// cannot start until they finish, so the requests queued meanwhile stay
// exactly where they are while the test looks at them.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { bootTestApp, createSecret } from './helpers.js';

process.env.SCRYPT_CONCURRENCY = '1';
process.env.SCRYPT_QUEUE_LIMIT = '1';

let app;
let scryptLoad;
let renderMetrics;
let iterations;

before(async () => {
  app = await bootTestApp();
  ({ scryptLoad } = await import('../src/crypto.js'));
  ({ renderMetrics } = await import('../src/metrics.js'));

  // Enough PBKDF2 iterations for about a second of work per thread.
  const sample = 20_000;
  const started = performance.now();
  crypto.pbkdf2Sync('x', 'y', sample, 32, 'sha512');
  iterations = Math.ceil((sample * 1000) / Math.max(1, performance.now() - started));
});

after(async () => {
  await app.close();
});

/** Occupies every thread of the pool; resolves when they are free again. */
function blockThreadPool() {
  const threads = Number(process.env.UV_THREADPOOL_SIZE) || 4;
  return Promise.all(
    Array.from(
      { length: threads },
      () => new Promise((resolve) => crypto.pbkdf2('x', 'y', iterations, 32, 'sha512', resolve))
    )
  );
}

/** Waits until `condition()` holds, polling; fails after a few seconds. */
async function until(condition, what) {
  const deadline = Date.now() + 5_000;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

const load = () => scryptLoad();

function postJson(pathname, body, signal) {
  return fetch(app.url(pathname), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal
  });
}

const attemptsOf = (token) =>
  app.db.db.prepare('SELECT attempts FROM secrets WHERE token = ?').get(token)?.attempts;

test('a create beyond the queue is turned away with 503 and stores nothing', async () => {
  const blocked = blockThreadPool();
  const protectedCreate = (n) => postJson('/api/secrets', { message: `queued-${n}`, passphrase: 'slow-on-purpose' });

  const first = protectedCreate(1);
  await until(() => load().running === 1, 'the first derivation');
  const second = protectedCreate(2);
  await until(() => load().waiting === 1, 'the second to queue');

  const before = app.db.countAll();
  const third = await protectedCreate(3);
  assert.equal(third.status, 503);
  assert.equal(third.headers.get('retry-after'), '2');
  assert.match((await third.json()).error, /busy.*nothing was stored/i);
  assert.equal(app.db.countAll(), before);
  assert.match(renderMetrics(), /^bar_busy_total\{route="create"\} 1$/m);

  await blocked;
  assert.equal((await first).status, 201);
  assert.equal((await second).status, 201);
});

test('a reveal beyond the queue is turned away without costing an attempt', async () => {
  const { body } = await createSecret(app, 'busy-reveal', { passphrase: 'the-real-one' });
  const guess = () => postJson(`/api/secrets/${body.token}/reveal`, { passphrase: 'a wrong guess' });

  const blocked = blockThreadPool();
  const first = guess();
  await until(() => load().running === 1, 'the first derivation');
  const second = guess();
  await until(() => load().waiting === 1, 'the second to queue');

  const json = await guess();
  assert.equal(json.status, 503);
  assert.equal(json.headers.get('retry-after'), '2');
  assert.equal((await json.json()).status, 'busy');

  // The confirmation form gets a page that keeps the link's key.
  const page = fetch(app.url(`/s/${body.token}`), {
    method: 'POST',
    headers: { 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'passphrase=another+wrong+guess'
  });

  await blocked;
  assert.equal((await first).status, 401);
  assert.equal((await second).status, 401);

  const refused = await page;
  const html = await refused.text();
  assert.equal(refused.status, 503);
  assert.equal(refused.headers.get('retry-after'), '2');
  assert.match(html, /The server is busy/);
  assert.doesNotMatch(html, /data-reveal-ended/);

  // Two guesses were checked and counted; the two turned away were not.
  assert.equal(attemptsOf(body.token), 2);
  assert.match(renderMetrics(), /^bar_busy_total\{route="reveal"\} 2$/m);
  assert.equal(app.db.countLive(body.token), 1);

  // And the right passphrase still opens it.
  const right = await postJson(`/api/secrets/${body.token}/reveal`, { passphrase: 'the-real-one' });
  assert.equal(right.status, 200);
});

test('a client that gives up while queued frees its place, and nothing is counted for it', async () => {
  const { body } = await createSecret(app, 'abandoned', { passphrase: 'the-real-one' });
  const guess = (signal) =>
    postJson(`/api/secrets/${body.token}/reveal`, { passphrase: 'a wrong guess' }, signal);

  const blocked = blockThreadPool();
  const first = guess();
  await until(() => load().running === 1, 'the first derivation');

  const controller = new AbortController();
  const abandoned = guess(controller.signal);
  await until(() => load().waiting === 1, 'the second to queue');
  controller.abort();
  await assert.rejects(abandoned, { name: 'AbortError' });
  await until(() => load().waiting === 0, 'the abandoned request to leave the queue');

  // Its place is free again: this one queues instead of being turned away.
  const third = guess();
  await until(() => load().waiting === 1, 'the third to queue');
  const fourth = await guess();
  assert.equal(fourth.status, 503, 'and the queue is full again');

  await blocked;
  assert.equal((await first).status, 401);
  assert.equal((await third).status, 401);
  assert.equal(attemptsOf(body.token), 2, 'the abandoned guess was never checked');
});
