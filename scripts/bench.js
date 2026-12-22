/**
 * Does a burst of passphrase attempts slow down everyone else?
 *
 * scrypt runs on libuv's thread pool (4 threads unless UV_THREADPOOL_SIZE says
 * otherwise), and so does every file read express.static makes. This times
 * requests for the bundled stylesheet while a burst of passphrase derivations
 * runs, once with scrypt free to fill the whole pool and once with the cap
 * src/crypto.js applies, each in a fresh process.
 *
 *   npm run bench               (builds the front end first)
 *   npm run bench -- --burst 32 --seconds 5
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index === -1 ? fallback : Number(process.argv[index + 1]);
}

const BURST = option('burst', 16);
const SECONDS = option('seconds', 4);
const POOL = Number(process.env.UV_THREADPOOL_SIZE) || 4;

if (process.argv.includes('--child')) {
  await child();
} else {
  await parent();
}

/* ------------------------------------------------------------------ parent */

async function parent() {
  const runs = [
    { label: `uncapped (scrypt may use all ${POOL} threads)`, env: { SCRYPT_CONCURRENCY: String(POOL) } },
    { label: `capped at ${Math.max(1, POOL - 1)} (the default)`, env: {} }
  ];

  console.log(
    `Static asset latency while ${BURST} passphrase checks run back to back, ` +
      `${SECONDS}s per phase, ${os.cpus().length} CPUs, pool of ${POOL}.\n`
  );

  const rows = [];
  for (const run of runs) {
    const result = await runChild(run.env);
    rows.push({ label: run.label, ...result });
  }

  const ms = (n) => `${n.toFixed(1)} ms`.padStart(10);
  console.log(
    `${'configuration'.padEnd(44)}${'idle p50'.padStart(10)}${'load p50'.padStart(10)}` +
      `${'load p99'.padStart(10)}${'load max'.padStart(10)}${'scrypt/s'.padStart(10)}`
  );
  for (const row of rows) {
    console.log(
      `${row.label.padEnd(44)}${ms(row.idle.p50)}${ms(row.loaded.p50)}${ms(row.loaded.p99)}` +
        `${ms(row.loaded.max)}${row.scryptPerSecond.toFixed(1).padStart(10)}`
    );
  }
}

function runChild(env) {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      process.execPath,
      [SELF, '--child', '--burst', String(BURST), '--seconds', String(SECONDS)],
      { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'inherit'] }
    );
    let out = '';
    proc.stdout.on('data', (chunk) => (out += chunk));
    proc.on('error', reject);
    proc.on('exit', (code) => {
      if (code !== 0) return reject(new Error(`benchmark child exited with ${code}`));
      resolve(JSON.parse(out.trim().split('\n').at(-1) ?? '{}'));
    });
  });
}

/* ------------------------------------------------------------------- child */

async function child() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bar-bench-'));
  process.env.DATABASE_PATH = path.join(dir, 'bench.db');
  process.env.SECRET_KEY = crypto.randomBytes(32).toString('hex');
  process.env.NODE_ENV = 'production';

  const { createApp } = await import('../src/app.js');
  const { assets } = await import('../src/assets.js');
  const { encryptWithPassphrase, decrypt, openPassphraseLayer } = await import('../src/crypto.js');
  const { expiryAfterHours, closeDatabase } = await import('../src/db.js');

  const server = createApp({ baseUrl: 'http://127.0.0.1', logRequests: false }).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address());
  const asset = `http://127.0.0.1:${port}${assets().css[0]}`;

  // One real protected payload; every attempt in the burst is a wrong guess at it.
  const binding = {
    token: crypto.randomUUID(),
    expiresAt: expiryAfterHours(1),
    requiresPassphrase: true,
    clientEncrypted: false
  };
  const inner = decrypt(await encryptWithPassphrase('x', 'right', binding), binding);

  const timeAsset = async () => {
    const started = performance.now();
    const response = await fetch(asset);
    await response.arrayBuffer();
    return performance.now() - started;
  };

  const sample = async (seconds) => {
    const latencies = [];
    const until = performance.now() + seconds * 1000;
    while (performance.now() < until) latencies.push(await timeAsset());
    return summarise(latencies);
  };

  for (let i = 0; i < 20; i += 1) await timeAsset(); // warm up
  const idle = await sample(SECONDS);

  let running = true;
  let derivations = 0;
  const attacker = async () => {
    while (running) {
      await openPassphraseLayer(inner, 'wrong').catch(() => {});
      derivations += 1;
    }
  };
  const started = performance.now();
  const burst = Array.from({ length: BURST }, attacker);
  const loaded = await sample(SECONDS);
  running = false;
  await Promise.all(burst);
  const scryptPerSecond = derivations / ((performance.now() - started) / 1000);

  await new Promise((resolve) => server.close(resolve));
  closeDatabase();
  fs.rmSync(dir, { recursive: true, force: true });

  process.stdout.write(`${JSON.stringify({ idle, loaded, scryptPerSecond })}\n`);
}

function summarise(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const at = (q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
  return { n: sorted.length, p50: at(0.5), p99: at(0.99), max: sorted.at(-1) };
}
