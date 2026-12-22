// DEMO_MODE: a public instance anyone can try. It must say so on every page and
// keep nothing for more than an hour, whatever a client asks for.
import test, { before, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { bootTestApp, createSecret, createEncryptedSecret, reveal } from './helpers.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'bar.js');
const BANNER = /data-demo-banner/;

let app;

before(async () => {
  app = await bootTestApp({ demoMode: true, repoUrl: 'https://example.com/repo' });
});

beforeEach(() => {
  app.db.db.prepare('DELETE FROM rate_limits').run();
});

after(async () => {
  await app.close();
});

const page = async (pathname) => (await fetch(app.url(pathname))).text();

test('every kind of page says it is a public demo', async () => {
  const { body } = await createSecret(app, 'demo secret');

  const pages = {
    compose: await page('/'),
    confirmation: await page(`/s/${body.token}`),
    secret: await (await reveal(app, body.token)).text(),
    destroyed: await (await reveal(app, body.token)).text(),
    unknown: await page('/nowhere')
  };

  for (const [name, html] of Object.entries(pages)) {
    assert.match(html, BANNER, name);
    assert.match(html, /Public demo\./, name);
  }
  assert.match(pages.compose, /href="https:\/\/example\.com\/repo"[^>]*>run your own</);
});

test('an instance that is not a demo shows no banner', async () => {
  const { createApp } = await import('../src/app.js');
  const server = createApp({ baseUrl: 'http://127.0.0.1', logRequests: false }).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    const { port } = /** @type {import('node:net').AddressInfo} */ (server.address());
    const html = await (await fetch(`http://127.0.0.1:${port}/`)).text();
    assert.doesNotMatch(html, BANNER);
    assert.match(html, /<option value="168"/, 'and offers every expiry');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('the form offers one hour only', async () => {
  const options = [...(await page('/')).matchAll(/<option value="(\d+)"/g)].map((m) => m[1]);
  assert.deepEqual(options, ['1']);
});

test('a longer expiry asked for through the API is capped at one hour, and the reply says so', async () => {
  for (const ttlHours of [24, 168, undefined]) {
    const before = Date.now();
    const { status, body } = await createEncryptedSecret(app, 'capped', { ttlHours });
    assert.equal(status, 201);
    assert.equal(body.expiresInHours, 1, String(ttlHours));

    const { expires_at: expiresAt } = app.db.db
      .prepare('SELECT expires_at FROM secrets WHERE token = ?')
      .get(body.token);
    const expiresMs = Date.parse(`${expiresAt.replace(' ', 'T')}Z`);
    assert.ok(expiresMs <= before + 3_600_000 + 1_000, `${ttlHours}: stored expiry is within the hour`);
  }
});

test('the CLI reports the expiry the server granted, not the one it asked for', async () => {
  const sent = await new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [CLI, 'send', '--server', app.url(''), '--ttl', '7d'],
      { env: { ...process.env, BAR_PASSPHRASE: undefined }, stdio: ['pipe', 'pipe', 'pipe'] }
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.end('sent to a demo');
  });

  assert.equal(sent.code, 0, sent.stderr);
  assert.match(sent.stderr, /expires after 1 hour\./);
  assert.match(sent.stderr, /you asked for 7d/);
});
