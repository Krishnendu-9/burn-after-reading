import { clientDigest } from './crypto.js';
import { db } from './db.js';

/**
 * A rate-limit store in the SQLite file the app already has open. The default
 * in-memory store resets on every restart and gives each process its own
 * budget. Redis is the usual fix; this one needs no extra service.
 *
 * Keys are client addresses (or /48 blocks), so each is stored as a keyed hash
 * (clientDigest): the counts work the same and the file holds no address.
 */

db.exec(`
  CREATE TABLE IF NOT EXISTS rate_limits (
    key      TEXT    PRIMARY KEY,
    hits     INTEGER NOT NULL,
    reset_at INTEGER NOT NULL          -- epoch milliseconds
  );

  CREATE INDEX IF NOT EXISTS idx_rate_limits_reset_at ON rate_limits (reset_at);
`);

const statements = {
  /** @type {import('better-sqlite3').Statement<[string], { hits: number, reset_at: number }>} */
  get: db.prepare('SELECT hits, reset_at FROM rate_limits WHERE key = ?'),
  start: db.prepare(`
    INSERT INTO rate_limits (key, hits, reset_at) VALUES (?, 1, ?)
    ON CONFLICT(key) DO UPDATE SET hits = 1, reset_at = excluded.reset_at
  `),
  bump: db.prepare('UPDATE rate_limits SET hits = hits + 1 WHERE key = ?'),
  decrement: db.prepare(
    'UPDATE rate_limits SET hits = hits - 1 WHERE key = ? AND hits > 0'
  ),
  reset: db.prepare('DELETE FROM rate_limits WHERE key = ?'),
  purge: db.prepare('DELETE FROM rate_limits WHERE reset_at <= ?')
};

/**
 * Read and write in one transaction, or two requests arriving together both
 * write count+1 and one hit is lost.
 */
const incrementWindow = db.transaction((scoped, now, windowMs) => {
  const existing = statements.get.get(scoped);

  // No window yet, or the previous one has elapsed — start a fresh one.
  if (!existing || existing.reset_at <= now) {
    const resetAt = now + windowMs;
    statements.start.run(scoped, resetAt);
    return { hits: 1, resetAt };
  }

  statements.bump.run(scoped);
  return { hits: existing.hits + 1, resetAt: existing.reset_at };
});

/** Drops windows that have already elapsed. Called from the hourly sweep. */
export function purgeRateLimits() {
  return statements.purge.run(Date.now()).changes;
}

export class SqliteRateLimitStore {
  /** express-rate-limit hands each store its own key prefix. */
  constructor(prefix) {
    this.prefix = prefix;
    this.windowMs = 60_000;
    // Tells express-rate-limit the counts are shared, not per-process.
    this.localKeys = false;
  }

  init(options) {
    this.windowMs = options.windowMs;
  }

  #key(key) {
    return `${this.prefix}:${clientDigest(key)}`;
  }

  increment(key) {
    // Immediate: a deferred transaction that reads first is refused its upgrade
    // to a write with SQLITE_BUSY, without waiting, if another process wrote in
    // between. Taking the write lock up front waits its turn instead.
    const { hits, resetAt } = incrementWindow.immediate(this.#key(key), Date.now(), this.windowMs);
    return { totalHits: hits, resetTime: new Date(resetAt) };
  }

  decrement(key) {
    statements.decrement.run(this.#key(key));
  }

  resetKey(key) {
    statements.reset.run(this.#key(key));
  }
}
