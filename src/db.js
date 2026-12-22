import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';

import { envString } from './env.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..');

const configuredPath = envString('DATABASE_PATH');
const DB_PATH = configuredPath
  ? path.resolve(ROOT, configuredPath)
  : path.join(ROOT, 'data', 'app.db');

// Owner-only when this creates the folder; a mounted volume keeps its own.
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true, mode: 0o700 });

export const db = new Database(DB_PATH);

/**
 * Owner-only files. Done before WAL is switched on, because SQLite creates
 * -wal and -shm with the main file's mode. Best effort: it fails harmlessly on
 * a file this process doesn't own, and Windows ignores it.
 */
for (const suffix of ['', '-wal', '-shm']) {
  try {
    fs.chmodSync(`${DB_PATH}${suffix}`, 0o600);
  } catch {
    // Missing, or not ours to change.
  }
}

/**
 * Deleted rows are overwritten with zeros, at the next checkpoint in WAL mode.
 * What this cannot reach (the log until it is reset, the filesystem beneath)
 * is in docs/threat-model.md, known limitations. Per connection, so set on every open.
 */
db.pragma('secure_delete = ON');

/**
 * WAL keeps reads from blocking the write that burns a secret. Switching a
 * brand-new file to WAL fails with SQLITE_BUSY at once, without waiting, if
 * another process is opening it too (cluster mode on first boot), so retry
 * briefly instead of crashing.
 */
function enableWal() {
  const deadline = Date.now() + 5_000;
  const pause = new Int32Array(new SharedArrayBuffer(4));

  for (;;) {
    try {
      db.pragma('journal_mode = WAL');
      return;
    } catch (error) {
      if (error.code !== 'SQLITE_BUSY' || Date.now() >= deadline) throw error;
      // A synchronous 25 ms pause: this runs once, at startup, before any request.
      Atomics.wait(pause, 0, 0, 25);
    }
  }
}

enableWal();

const addedColumns = {
  requires_passphrase: 'INTEGER NOT NULL DEFAULT 0',
  attempts: 'INTEGER NOT NULL DEFAULT 0',
  // 1 when the payload wraps browser ciphertext the server holds no key for.
  client_encrypted: 'INTEGER NOT NULL DEFAULT 0'
};

/**
 * Creates the table and adds columns an older database lacks. One immediate
 * transaction: two processes opening a new file together could otherwise both
 * see a column missing, and the second ALTER would crash its process.
 */
const migrate = db.transaction(() => {
  db.exec(`
    CREATE TABLE IF NOT EXISTS secrets (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      token       TEXT    NOT NULL UNIQUE,
      payload     TEXT    NOT NULL,
      created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
      expires_at  TEXT    NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_secrets_expires_at ON secrets (expires_at);

    -- Redundant with the UNIQUE constraint's own index.
    DROP INDEX IF EXISTS idx_secrets_token;
  `);

  const columns = /** @type {{ name: string }[]} */ (db.prepare('PRAGMA table_info(secrets)').all());
  const existing = new Set(columns.map((column) => column.name));

  for (const [name, definition] of Object.entries(addedColumns)) {
    if (!existing.has(name)) {
      db.exec(`ALTER TABLE secrets ADD COLUMN ${name} ${definition}`);
    }
  }
});

migrate.immediate();

/**
 * Wrong passphrases allowed before the secret is destroyed.
 *
 * Rate limits are per address, so without this a guesser spread across many
 * addresses could keep going for the whole TTL. A missing passphrase counts
 * too, since every 401 confirms the secret is still unread.
 *
 * The cost, accepted on purpose: someone who has the link but not the
 * passphrase can destroy the secret with five requests. Destruction is visible
 * and a new link fixes it; unbounded guessing ends in disclosure, which nothing
 * undoes.
 */
const MAX_PASSPHRASE_ATTEMPTS = 5;

/**
 * @typedef {object} SecretRow
 * @property {string} payload
 * @property {string} created_at  UTC, "YYYY-MM-DD HH:MM:SS"
 * @property {string} expires_at  UTC, "YYYY-MM-DD HH:MM:SS"
 * @property {number} requires_passphrase  0 or 1
 * @property {number} client_encrypted     0 or 1
 * @property {number} attempts
 */

/**
 * @template {unknown[]} P
 * @template [R=unknown]
 * @typedef {import('better-sqlite3').Statement<P, R>} Statement
 */

const statements = {
  /** @type {Statement<[{ token: string, payload: string, expiresAt: string, requiresPassphrase: number, clientEncrypted: number }]>} */
  insert: db.prepare(`
    INSERT INTO secrets (token, payload, expires_at, requires_passphrase, client_encrypted)
    VALUES (@token, @payload, @expiresAt, @requiresPassphrase, @clientEncrypted)
  `),
  /** @type {Statement<[string], SecretRow>} */
  selectForBurn: db.prepare(`
    SELECT payload, created_at, expires_at, requires_passphrase, client_encrypted, attempts
    FROM secrets
    WHERE token = ? AND expires_at > datetime('now')
  `),
  /** @type {Statement<[string]>} */
  consume: db.prepare(`
    DELETE FROM secrets
    WHERE token = ? AND expires_at > datetime('now')
  `),
  /** @type {Statement<[string]>} */
  deleteByToken: db.prepare('DELETE FROM secrets WHERE token = ?'),
  /** @type {Statement<[string]>} */
  bumpAttempts: db.prepare('UPDATE secrets SET attempts = attempts + 1 WHERE token = ?'),
  /** @type {Statement<[]>} */
  purgeExpired: db.prepare(`DELETE FROM secrets WHERE expires_at <= datetime('now')`),
  /** @type {Statement<[string], { n: number }>} */
  countLive: db.prepare(`
    SELECT COUNT(*) AS n
    FROM secrets
    WHERE token = ? AND expires_at > datetime('now')
  `),
  /** @type {Statement<[], { ok: number }>} */
  ping: db.prepare('SELECT 1 AS ok'),
  /** @type {Statement<[], { n: number }>} */
  countAll: db.prepare('SELECT COUNT(*) AS n FROM secrets'),
  /** @type {Statement<[], { n: number }>} */
  countUnexpired: db.prepare(`SELECT COUNT(*) AS n FROM secrets WHERE expires_at > datetime('now')`),
  /** @type {Statement<[string], { n: number }>} */
  countExpiringAfter: db.prepare('SELECT COUNT(*) AS n FROM secrets WHERE expires_at > ?')
};

/**
 * How much of the storage ceiling rows that outlive a horizon may hold
 * (docs/adr/0008-reserve-storage-for-short-lived-secrets.md).
 *
 * Rate limits are per address, and addresses are cheap, so a determined client
 * can always fill a shared ceiling. What these shares bound is how long that
 * lasts: rows still alive a day from now may take a quarter of it, rows alive
 * an hour from now three quarters. The last quarter only ever holds secrets
 * that expire within the hour, so filling it means keeping up the flood, and
 * the shortest expiry is never locked out for longer than that.
 */
const LONG_LIVED_SHARES = Object.freeze([
  Object.freeze({ beyondHours: 24, share: 0.25 }),
  Object.freeze({ beyondHours: 1, share: 0.75 })
]);

/**
 * @typedef {'stored' | 'full' | 'long-lived-full'} StoreResult
 *   `long-lived-full`: there is room, but only for a secret that expires sooner.
 */

/**
 * Why a row expiring at `expiresAt` can't be stored, or null if it can.
 * @param {string} expiresAt
 * @param {number} maxRows
 * @param {number} rows what counts against the ceiling right now
 * @returns {'full' | 'long-lived-full' | null}
 */
function refusal(expiresAt, maxRows, rows) {
  if (rows >= maxRows) return 'full';

  for (const { beyondHours, share } of LONG_LIVED_SHARES) {
    const horizon = expiryAfterHours(beyondHours);
    if (expiresAt <= horizon) continue;
    if ((statements.countExpiringAfter.get(horizon)?.n ?? 0) >= Math.floor(maxRows * share)) {
      return 'long-lived-full';
    }
  }
  return null;
}

/**
 * Count and insert in one immediate transaction. Checked apart, every request
 * in flight could see the last free slot, and a passphrase secret spends
 * ~100 ms in scrypt before it gets here.
 */
const insertWithinCeiling = db.transaction(
  /**
   * @param {{ token: string, payload: string, expiresAt: string, requiresPassphrase: number, clientEncrypted: number }} row
   * @param {number} maxRows
   * @returns {StoreResult}
   */
  (row, maxRows) => {
    if (countAll() >= maxRows) {
      // The ceiling is about live storage: reclaim dead rows before refusing.
      purgeExpired();
    }

    const refused = refusal(row.expiresAt, maxRows, countAll());
    if (refused) return refused;

    statements.insert.run(row);
    return 'stored';
  }
);

/**
 * The same verdict as createSecret() would reach, without writing anything,
 * for a request about to spend ~100 ms of scrypt on a row that may not fit.
 * Expired rows don't count, since the insert would reclaim them. Advisory
 * only: the insert checks again in its own transaction.
 *
 * @param {string} expiresAt
 * @param {{ maxRows?: number }} [limits]
 * @returns {'full' | 'long-lived-full' | null}
 */
export function storageRefusal(expiresAt, { maxRows = Infinity } = {}) {
  return refusal(expiresAt, maxRows, statements.countUnexpired.get()?.n ?? 0);
}

/**
 * A moment `hours` from now in SQLite's own "YYYY-MM-DD HH:MM:SS" UTC form,
 * so it compares correctly against datetime('now'). Computed here rather than
 * by SQLite because the exact stored value is bound into the payload's
 * associated data, which has to be known before the row is written.
 *
 * @param {number} hours
 * @param {number} [now]
 */
export function expiryAfterHours(hours, now = Date.now()) {
  return new Date(now + hours * 3_600_000).toISOString().slice(0, 19).replace('T', ' ');
}

/**
 * Store an encrypted payload under a token.
 * @param {{ token: string, payload: string, expiresAt: string,
 *           requiresPassphrase?: boolean, clientEncrypted?: boolean }} secret
 * @param {{ maxRows?: number }} [limits] refuse rather than grow past this
 * @returns {StoreResult} anything but `stored` means nothing was written.
 */
export function createSecret(
  { token, payload, expiresAt, requiresPassphrase = false, clientEncrypted = false },
  { maxRows = Infinity } = {}
) {
  const row = {
    token,
    payload,
    expiresAt,
    requiresPassphrase: requiresPassphrase ? 1 : 0,
    clientEncrypted: clientEncrypted ? 1 : 0
  };

  return insertWithinCeiling.immediate(row, maxRows);
}

/**
 * @typedef {{ status: 'ok', message: string, createdAt: string, clientEncrypted: boolean }
 *   | { status: 'missing' }
 *   | { status: 'unreadable' }
 *   | { status: 'busy' }
 *   | { status: 'exhausted' }
 *   | { status: 'locked', attemptsLeft: number }} BurnResult
 */

/**
 * Counts one wrong passphrase, destroying the secret on the last allowed one.
 * Immediate, so two wrong guesses arriving together are counted as two.
 */
const recordFailedAttempt = db.transaction(
  /**
   * @param {string} token
   * @returns {BurnResult}
   */
  (token) => {
    const row = statements.selectForBurn.get(token);
    if (!row) return { status: 'missing' };

    const used = row.attempts + 1;

    if (used >= MAX_PASSPHRASE_ATTEMPTS) {
      statements.deleteByToken.run(token);
      return { status: 'exhausted' };
    }

    statements.bumpAttempts.run(token);
    return { status: 'locked', attemptsLeft: MAX_PASSPHRASE_ATTEMPTS - used };
  }
);

/**
 * Thrown by an `unseal` callback when the server itself can't open a row: its
 * key changed without rotation, or the row was altered. Never the reader's
 * fault, so it costs no attempt and the row is kept.
 */
export class UnreadableSecretError extends Error {
  /** @param {unknown} cause */
  constructor(cause) {
    super('The server could not decrypt this secret', { cause });
    this.name = 'UnreadableSecretError';
  }
}

/**
 * Thrown by an `unseal` callback that gave up before testing anything: no
 * thread was free for scrypt, or the client went away while waiting for one.
 * No passphrase was checked, so no attempt is counted and the row is kept.
 */
export class NotAttemptedError extends Error {
  /** @param {unknown} cause */
  constructor(cause) {
    super('The passphrase was not checked', { cause });
    this.name = 'NotAttemptedError';
  }
}

/**
 * Fetch, unseal and destroy a secret, handing the plaintext to at most one
 * caller. The whole guarantee of the app lives here. Whether that caller's
 * response then arrives is out of its hands: delivery is at most once
 * (docs/adr/0007-at-most-once.md).
 *
 * Unsealing is async (scrypt runs on the thread pool), so no lock can be held
 * across it, and several callers may unseal the same row at once. The DELETE
 * afterwards decides: SQLite removes the row for exactly one of them, and only
 * that one gets the message. Returning the message because the SELECT found a
 * row would hand it to every concurrent reader; test/race.test.js catches that.
 *
 * If `unseal` throws, the row is kept and the attempt counted, unless it threw
 * UnreadableSecretError or NotAttemptedError, which count nothing.
 *
 * @param {string} token
 * @param {(row: SecretRow) => string | Promise<string>} unseal
 * @returns {Promise<BurnResult>}
 */
export async function burnSecret(token, unseal) {
  const row = statements.selectForBurn.get(token);
  if (!row) return { status: 'missing' };

  let message;
  try {
    message = await unseal(row);
  } catch (error) {
    if (error instanceof UnreadableSecretError) return { status: 'unreadable' };
    if (error instanceof NotAttemptedError) return { status: 'busy' };
    return recordFailedAttempt.immediate(token);
  }

  if (statements.consume.run(token).changes !== 1) {
    return { status: 'missing' };
  }

  return {
    status: 'ok',
    message,
    createdAt: row.created_at,
    clientEncrypted: row.client_encrypted === 1
  };
}

/**
 * Live rows for a token. For tests only: an existence check reachable over
 * HTTP is exactly the leak the two-step reveal avoids.
 *
 * @param {string} token
 */
export function countLive(token) {
  return statements.countLive.get(token)?.n ?? 0;
}

/** Total rows on disk, expired ones included: what the storage ceiling counts. */
export function countAll() {
  return statements.countAll.get()?.n ?? 0;
}

/** Drop rows nobody will ever be able to read again. */
export function purgeExpired() {
  return statements.purgeExpired.run().changes;
}

/** Throws if the database no longer answers; the health endpoint reports on it. */
export function pingDatabase() {
  statements.ping.get();
}

/**
 * Folds the write-ahead log into the main file and truncates it, so burned
 * pages don't linger in the -wal file. Run by the hourly sweep and on
 * shutdown. With readers in the way it does what it can; the next run
 * finishes.
 */
export function checkpointWal() {
  db.pragma('wal_checkpoint(TRUNCATE)');
}

/** Closes cleanly on shutdown, so a restart leaves no -wal to recover. */
export function closeDatabase() {
  if (!db.open) return;
  try {
    checkpointWal();
  } finally {
    db.close();
  }
}
