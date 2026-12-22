/**
 * How much traffic one process handles, and where it saturates.
 *
 * Starts the real app in a child process with a fresh database, then drives
 * it over HTTP with a fixed number of concurrent connections, one scenario at
 * a time:
 *
 *   page      GET /s/<token>, the confirmation page (renders, never reads the DB)
 *   create    POST /api/secrets with browser ciphertext (one INSERT)
 *   reveal    create, then POST /api/secrets/<token>/reveal; the reveal is timed
 *   protected the same with a passphrase: scrypt on both sides, so this is the
 *             ceiling the thread pool sets (ADR 0006)
 *
 * Every request comes from a different made-up address (X-Forwarded-For, with
 * the app trusting one proxy), so the rate limiters still do their SQLite
 * work on every request but never refuse one. The generator shares the
 * machine with the server, so treat the numbers as a floor.
 *
 *   npm run loadtest                                 (builds the front end first)
 *   npm run loadtest -- --seconds 10 --connections 64
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { encryptMessage, passphraseVerifier } from '../src/client/e2e.js';

const SELF = fileURLToPath(import.meta.url);

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index === -1 ? fallback : Number(process.argv[index + 1]);
}

const SECONDS = option('seconds', 5);
const CONNECTIONS = option('connections', 32);

if (process.argv.includes('--serve')) {
  await serve();
} else {
  await drive();
}

/* ------------------------------------------------------- the server, child */

async function serve() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bar-load-'));
  process.env.DATABASE_PATH = path.join(dir, 'load.db');
  process.env.SECRET_KEY = crypto.randomBytes(32).toString('hex');
  process.env.NODE_ENV = 'production';
  // The storage ceiling is not what is being measured.
  process.env.MAX_SECRETS = '100000000';

  const { createApp } = await import('../src/app.js');
  const { closeDatabase } = await import('../src/db.js');

  const server = createApp({
    baseUrl: 'http://127.0.0.1',
    logRequests: false,
    trustProxy: 1
  }).listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));

  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address());
  process.stdout.write(`${port}\n`);

  // The parent closes stdin when it is done.
  process.stdin.resume();
  process.stdin.on('end', () => {
    server.close(() => {
      closeDatabase();
      fs.rmSync(dir, { recursive: true, force: true });
      process.exit(0);
    });
  });
}

/* ------------------------------------------------------ the driver, parent */

async function drive() {
  const child = spawn(process.execPath, [SELF, '--serve'], {
    stdio: ['pipe', 'pipe', 'inherit']
  });
  const port = await new Promise((resolve, reject) => {
    child.stdout.once('data', (chunk) => resolve(Number(String(chunk).trim())));
    child.once('exit', (code) => reject(new Error(`server exited with ${code}`)));
  });
  const base = `http://127.0.0.1:${port}`;

  console.log(
    `${CONNECTIONS} connections, ${SECONDS}s per scenario. ` +
      `${os.cpus()[0]?.model.trim() ?? 'unknown CPU'}, ${os.cpus().length} logical CPUs, ` +
      `${os.platform()} ${os.release()}, Node ${process.versions.node}.\n`
  );

  const { ciphertext, key } = await encryptMessage('load test secret');
  const standIn = await passphraseVerifier('load test passphrase', key);

  let address = 0;
  /** A fresh made-up client address per request: 10.x.y.z. */
  const nextAddress = () => {
    address += 1;
    return `10.${(address >> 16) & 255}.${(address >> 8) & 255}.${address & 255}`;
  };

  /**
   * @param {string} pathname
   * @param {object} [body] sent as JSON with POST; GET without
   */
  const call = async (pathname, body) => {
    const response = await fetch(base + pathname, {
      method: body ? 'POST' : 'GET',
      headers: {
        'X-Forwarded-For': nextAddress(),
        ...(body ? { 'Content-Type': 'application/json' } : {})
      },
      body: body ? JSON.stringify(body) : undefined
    });
    const text = await response.text();
    return { status: response.status, text };
  };

  const create = async (passphrase) => {
    const { status, text } = await call('/api/secrets', { ciphertext, ttlHours: 1, passphrase });
    if (status !== 201) throw new Error(`create answered ${status}`);
    return JSON.parse(text).token;
  };

  const anyToken = crypto.randomUUID();

  /** Each returns the latency of the request it times, in ms; throws on a wrong answer. */
  const scenarios = {
    page: async () => {
      const started = performance.now();
      const { status } = await call(`/s/${anyToken}`);
      if (status !== 200) throw new Error(`page answered ${status}`);
      return performance.now() - started;
    },
    create: async () => {
      const started = performance.now();
      await create();
      return performance.now() - started;
    },
    reveal: async () => {
      const token = await create();
      const started = performance.now();
      const { status } = await call(`/api/secrets/${token}/reveal`, {});
      if (status !== 200) throw new Error(`reveal answered ${status}`);
      return performance.now() - started;
    },
    protected: async () => {
      const token = await create(standIn);
      const started = performance.now();
      const { status } = await call(`/api/secrets/${token}/reveal`, { passphrase: standIn });
      if (status !== 200) throw new Error(`protected reveal answered ${status}`);
      return performance.now() - started;
    }
  };

  const rows = [];
  for (const [name, run] of Object.entries(scenarios)) {
    for (let i = 0; i < 20; i += 1) await run(); // warm up
    rows.push({ name, ...(await measure(run)) });
  }

  child.stdin.end();

  const ms = (n) => `${n.toFixed(1)} ms`.padStart(11);
  console.log(
    `${'scenario'.padEnd(12)}${'timed'.padStart(9)}${'per sec'.padStart(10)}` +
      `${'p50'.padStart(11)}${'p99'.padStart(11)}${'max'.padStart(11)}${'errors'.padStart(8)}`
  );
  for (const row of rows) {
    console.log(
      `${row.name.padEnd(12)}${String(row.n).padStart(9)}${row.perSecond.toFixed(0).padStart(10)}` +
        `${ms(row.p50)}${ms(row.p99)}${ms(row.max)}${String(row.errors).padStart(8)}`
    );
  }

  console.log(
    '\nreveal and protected time the reveal only, but each first creates its secret, ' +
      'so the server\nanswers twice the requests per second shown.'
  );

  const failed = rows.filter((row) => row.errors > 0);
  if (failed.length > 0) {
    console.error(`\n${failed.map((row) => `${row.name}: ${row.firstError}`).join('\n')}`);
    process.exitCode = 1;
  }
}

/**
 * Runs `run` on CONNECTIONS loops at once for SECONDS.
 * @param {() => Promise<number>} run
 */
async function measure(run) {
  const latencies = [];
  let errors = 0;
  let firstError = null;
  const until = performance.now() + SECONDS * 1000;
  const started = performance.now();

  const loop = async () => {
    while (performance.now() < until) {
      try {
        latencies.push(await run());
      } catch (error) {
        errors += 1;
        firstError ??= error.message;
      }
    }
  };
  await Promise.all(Array.from({ length: CONNECTIONS }, loop));

  const elapsed = (performance.now() - started) / 1000;
  const sorted = latencies.sort((a, b) => a - b);
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] ?? 0;
  return {
    n: sorted.length,
    perSecond: sorted.length / elapsed,
    p50: at(0.5),
    p99: at(0.99),
    max: sorted.at(-1) ?? 0,
    errors,
    firstError
  };
}
