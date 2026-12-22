/**
 * Starts the real server for the browser tests: a fresh database and a
 * throwaway key on every run, so nothing carries over between runs and the
 * rate limits start from zero. Usage: node browser/serve.js <port>
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const port = process.argv[2] ?? '3100';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bar-browser-'));

Object.assign(process.env, {
  PORT: port,
  BASE_URL: `http://localhost:${port}`,
  DATABASE_PATH: path.join(dir, 'browser.db'),
  SECRET_KEY: crypto.randomBytes(32).toString('hex'),
  LOG_REQUESTS: 'false',
  NODE_ENV: 'test'
});

process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));

await import('../server.js');
