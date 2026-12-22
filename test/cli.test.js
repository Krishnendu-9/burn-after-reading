import test, { before, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { bootTestApp, createSecret } from './helpers.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'bar.js');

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

/**
 * Runs the CLI as a user would. Asynchronous on purpose: the server under
 * test lives in this process, and spawnSync would block it from answering.
 */
function bar(args, { input = '', env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      env: { ...process.env, BAR_PASSPHRASE: undefined, ...env },
      stdio: ['pipe', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(input);
  });
}

// The test app builds links from http://127.0.0.1 with no port.
const reachable = (link) => link.replace('http://127.0.0.1', app.url('')).trim();

test('send prints a link with the key after #, and read opens it exactly once', async () => {
  const sent = await bar(['send', '--server', app.url('')], { input: 'from the cli 🔥\n' });
  assert.equal(sent.code, 0, sent.stderr);

  const link = reachable(sent.stdout);
  assert.match(link, /\/s\/[0-9a-f-]{36}#[A-Za-z0-9_-]{43}$/);

  // The server stored ciphertext: nothing it holds contains the message.
  const token = link.match(/\/s\/([0-9a-f-]{36})/)[1];
  const { payload } = app.db.db.prepare('SELECT payload FROM secrets WHERE token = ?').get(token);
  assert.ok(!payload.includes('from the cli'));

  const read = await bar(['read', link]);
  assert.equal(read.code, 0, read.stderr);
  assert.equal(read.stdout, 'from the cli 🔥', 'the trailing newline from the pipe is dropped');

  const again = await bar(['read', link]);
  assert.equal(again.code, 3);
  assert.match(again.stderr, /already read|expired|never existed/);
});

test('a passphrase is taken from the environment and only its stand-in is sent', async () => {
  const env = { BAR_PASSPHRASE: 'cli passphrase' };
  const sent = await bar(['send', '--server', app.url(''), '--passphrase', '--ttl', '1h'], {
    input: 'protected by the cli',
    env
  });
  assert.equal(sent.code, 0, sent.stderr);
  const link = reachable(sent.stdout);

  const wrong = await bar(['read', '--passphrase', link], { env: { BAR_PASSPHRASE: 'nope' } });
  assert.equal(wrong.code, 2);
  assert.match(wrong.stderr, /4 attempts left/);

  const missing = await bar(['read', link]);
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /rerun with --passphrase/);

  const right = await bar(['read', '--passphrase', link], { env });
  assert.equal(right.code, 0, right.stderr);
  assert.equal(right.stdout, 'protected by the cli');
});

test('read also opens a secret created as plaintext, which has no key', async () => {
  const { body } = await createSecret(app, 'made by a plain API client');

  const read = await bar(['read', reachable(body.url)]);
  assert.equal(read.code, 0, read.stderr);
  assert.equal(read.stdout, 'made by a plain API client');
});

test('a link that lost its key reports it rather than printing ciphertext', async () => {
  const sent = await bar(['send', '--server', app.url('')], { input: 'keyless' });
  const withoutKey = reachable(sent.stdout).split('#')[0];

  const read = await bar(['read', withoutKey]);
  assert.equal(read.code, 1);
  assert.match(read.stderr, /no key/);
  assert.equal(read.stdout, '');
});

test('bad input is refused before anything is sent', async () => {
  const cases = [
    [['send', '--server', app.url(''), '--ttl', '2d'], /--ttl must be/],
    [['send', '--server', app.url('')], /empty/],
    [['send', '--server', app.url(''), '--passphrase'], /BAR_PASSPHRASE/],
    [['read', 'https://example.com/not/a/secret'], /not a secret link/],
    [['nonsense'], /unknown command/]
  ];

  const stored = app.db.countAll();
  for (const [args, pattern] of cases) {
    const { code, stderr } = await bar(args, { input: pattern.source === 'empty' ? '' : 'x' });
    assert.equal(code, 1, args.join(' '));
    assert.match(stderr, pattern, args.join(' '));
  }
  assert.equal(app.db.countAll(), stored, 'nothing was stored');
});
