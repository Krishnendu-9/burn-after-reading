// server.js itself, run as the real process: the startup message for the
// commonest mistake, the health check, a clean shutdown, and slow clients
// being cut off. Everything else is tested against createApp() directly.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Every setting server.js reads, blank. A value already in the environment
 * wins over .env, and blank counts as unset, so a developer's own .env (a real
 * SECRET_KEY, a METRICS_TOKEN, DEMO_MODE) can't leak into these runs.
 */
const BLANK = Object.fromEntries(
  [
    'SECRET_KEY', 'SECRET_KEY_FILE', 'SECRET_KEY_PREVIOUS', 'SECRET_KEY_PREVIOUS_FILE',
    'METRICS_TOKEN', 'METRICS_TOKEN_FILE', 'BASE_URL', 'TRUST_PROXY', 'MAX_SECRETS',
    'REPO_URL', 'AUTHOR_NAME', 'DEMO_MODE', 'SCRYPT_CONCURRENCY', 'SCRYPT_QUEUE_LIMIT',
    'LOG_REQUESTS', 'LOG_FORMAT', 'DATABASE_PATH', 'PORT'
  ].map((name) => [name, ''])
);

/** A port nothing is listening on right now. */
async function freePort() {
  const probe = net.createServer().listen(0, '127.0.0.1');
  await new Promise((resolve) => probe.once('listening', resolve));
  const { port } = /** @type {net.AddressInfo} */ (probe.address());
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

/** Starts server.js with a throwaway database and the given settings. */
async function startServer(settings = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bar-server-'));
  const port = await freePort();
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      ...BLANK,
      NODE_ENV: 'test',
      LOG_FORMAT: 'json',
      LOG_REQUESTS: '0',
      PORT: String(port),
      DATABASE_PATH: path.join(dir, 'server.db'),
      SECRET_KEY: crypto.randomBytes(32).toString('hex'),
      ...settings
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => (stdout += chunk));
  child.stderr.on('data', (chunk) => (stderr += chunk));

  const exited = new Promise((resolve) =>
    child.once('exit', (code, signal) => resolve({ code, signal }))
  );

  /** Resolves once the server has logged that it is listening. */
  const ready = new Promise((resolve, reject) => {
    const check = () => {
      if (/"event":"listening"/.test(stdout)) resolve(undefined);
    };
    child.stdout.on('data', check);
    exited.then(() => reject(new Error(`server.js exited before listening:\n${stderr}`)));
  });
  // The startup-failure tests never wait for this; still a failure when awaited.
  ready.catch(() => {});

  return {
    child,
    port,
    ready,
    exited,
    output: () => ({ stdout, stderr }),
    async stop() {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await exited;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
}

test('without a SECRET_KEY it refuses to start and says how to fix it', async () => {
  const server = await startServer({ SECRET_KEY: '' });
  try {
    const { code } = await server.exited;
    const { stderr } = server.output();
    assert.equal(code, 1);
    assert.match(stderr, /SECRET_KEY is not set/);
    assert.match(stderr, /Fix: run `npm run keygen`/);
    assert.doesNotMatch(stderr, /\n\s+at /, 'a fixable message, not a stack trace');
  } finally {
    await server.stop();
  }
});

test('a METRICS_TOKEN that is too short stops it with its own fix', async () => {
  const server = await startServer({ METRICS_TOKEN: 'short' });
  try {
    const { code } = await server.exited;
    assert.equal(code, 1);
    assert.match(server.output().stderr, /npm run keygen -- --metrics/);
  } finally {
    await server.stop();
  }
});

test('it starts and answers the health check', async () => {
  const server = await startServer();
  try {
    await server.ready;
    const response = await fetch(`http://127.0.0.1:${server.port}/healthz`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: 'ok' });
  } finally {
    await server.stop();
  }
});

test(
  'SIGTERM shuts it down cleanly',
  // Windows has no signals: kill() there ends the process outright.
  { skip: process.platform === 'win32' && 'Windows cannot deliver SIGTERM' },
  async () => {
    const server = await startServer();
    try {
      await server.ready;
      server.child.kill('SIGTERM');
      const { code } = await server.exited;
      assert.equal(code, 0);
      assert.match(server.output().stdout, /"event":"shutdown"/);
    } finally {
      await server.stop();
    }
  }
);

test('a client that never finishes its headers is cut off', { timeout: 30_000 }, async () => {
  // Slowloris: hold a socket by trickling a request that never ends. Node's
  // default would wait up to five minutes; server.js allows 10 seconds,
  // checked every 2.
  const server = await startServer();
  try {
    await server.ready;
    const socket = net.connect(server.port, '127.0.0.1');
    let received = '';
    socket.on('data', (chunk) => (received += chunk));
    socket.write('GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ');

    const started = Date.now();
    await new Promise((resolve) => socket.once('close', resolve));
    const seconds = (Date.now() - started) / 1000;

    assert.ok(seconds >= 8 && seconds < 20, `closed after ${seconds.toFixed(1)} s`);
    assert.match(received, /^HTTP\/1\.1 408/);
  } finally {
    await server.stop();
  }
});
