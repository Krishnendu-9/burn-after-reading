import crypto from 'node:crypto';

import { envNumber, envSecret } from './env.js';
import { limitConcurrency } from './concurrency.js';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96-bit nonce, the recommended size for GCM
const AUTH_TAG_LENGTH = 16;

// Checked as text: Buffer.from(…, 'hex') stops quietly at the first non-hex
// character, so a key with a stray character would otherwise pass as 32 bytes.
const HEX_KEY = /^[0-9a-f]{64}$/i;

/**
 * @param {string} raw
 * @param {string} label
 */
function parseKey(raw, label) {
  const text = String(raw).trim();

  if (!HEX_KEY.test(text)) {
    // The length only; the value itself is never echoed.
    const detail = text.length === 64 ? 'some of them not hex' : `got ${text.length}`;
    throw new Error(`${label} must be 32 bytes encoded as 64 hex characters (${detail}).`);
  }

  return Buffer.from(text, 'hex');
}

/** @type {Buffer[] | null} */
let cachedKeys = null;

/**
 * Every key this process can decrypt with, newest first. Only SECRET_KEY
 * encrypts; SECRET_KEY_PREVIOUS (comma-separated) is for reading secrets
 * written before a rotation.
 *
 * @returns {Buffer[]}
 */
function getKeys() {
  if (cachedKeys) return cachedKeys;

  const primary = envSecret('SECRET_KEY');
  if (!primary) {
    throw new Error(
      'SECRET_KEY is not set. Run `npm run keygen` and add it to .env, ' +
        'or point SECRET_KEY_FILE at a file holding it.'
    );
  }

  const previous = (envSecret('SECRET_KEY_PREVIOUS') ?? '')
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);

  cachedKeys = [
    parseKey(primary, 'SECRET_KEY'),
    ...previous.map((raw, index) => parseKey(raw, `SECRET_KEY_PREVIOUS[${index}]`))
  ];
  return cachedKeys;
}

/** Throws now, with a fixable message, if the configured keys are unusable. */
export function checkKeys() {
  getKeys();
}

/* ----------------------------------------------------- binding to the row */

/**
 * @typedef {object} RowBinding  The row a payload is stored in.
 * @property {string} token
 * @property {string} expiresAt  UTC, "YYYY-MM-DD HH:MM:SS", exactly as stored
 * @property {boolean} requiresPassphrase
 * @property {boolean} clientEncrypted
 */

const PAYLOAD_VERSION = 'v2';
const AAD_LABEL = 'burn-after-reading row v2';
const SQLITE_TIME = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;

/**
 * The row's columns as GCM associated data. Someone who can write to the
 * database but has no SECRET_KEY cannot move a payload into a row whose link
 * they hold, push its expiry out, or flip its flags: any of those fails the tag
 * check and the secret reads as unreadable. `attempts` is left out on purpose —
 * a writer can always restore its starting value of zero, so binding it would
 * prove nothing.
 *
 * @param {RowBinding | undefined} binding
 */
function associatedData(binding) {
  const { token, expiresAt, requiresPassphrase, clientEncrypted } = binding ?? /** @type {Partial<RowBinding>} */ ({});

  if (typeof token !== 'string' || token === '') {
    throw new Error('A payload must be bound to a token');
  }
  if (typeof expiresAt !== 'string' || !SQLITE_TIME.test(expiresAt)) {
    throw new Error('A payload must be bound to its expiry');
  }
  if (typeof requiresPassphrase !== 'boolean' || typeof clientEncrypted !== 'boolean') {
    throw new Error('A payload must be bound to its flags');
  }

  const fields = [AAD_LABEL, token, expiresAt, Number(requiresPassphrase), Number(clientEncrypted)];
  return Buffer.from(fields.join('\n'), 'utf8');
}

/**
 * Version 1 payloads ("iv:tag:ciphertext", no prefix) were bound to the token
 * alone. They are still read so that secrets already waiting survive a
 * deploy; none are written. Safe to delete once the longest TTL (7 days) has
 * passed since every instance ran v2. A v2 payload cannot be passed off as v1
 * by stripping its prefix, because its tag covers different associated data.
 */
/** @param {RowBinding | undefined} binding */
function legacyAssociatedData(binding) {
  if (typeof binding?.token !== 'string' || binding.token === '') {
    throw new Error('A payload must be bound to a token');
  }
  return Buffer.from(binding.token, 'utf8');
}

/* ------------------------------------------------------- the server layer */

/**
 * @param {Buffer} key
 * @param {string} plaintext
 * @param {Buffer | null} aad
 * @returns {string[]} iv, tag and ciphertext, hex encoded
 */
function seal(key, plaintext, aad) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  if (aad) cipher.setAAD(aad);

  const ciphertext = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((b) => b.toString('hex'));
}

/**
 * @param {Buffer} key
 * @param {Buffer[]} parts iv, tag and ciphertext
 * @param {Buffer | null} aad
 */
function open(key, [iv, authTag, ciphertext], aad) {
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/**
 * Encrypts with SECRET_KEY, bound to the row it will be stored in.
 * @param {string} plaintext
 * @param {RowBinding} binding
 * @returns {string} "v2:iv:authTag:ciphertext", hex encoded
 */
export function encrypt(plaintext, binding) {
  const aad = associatedData(binding);
  return [PAYLOAD_VERSION, ...seal(getKeys()[0], plaintext, aad)].join(':');
}

/**
 * Reverses encrypt(). Throws if the payload was tampered with, belongs to a
 * different row, or no configured key reads it. Trying each key blindly is
 * safe: a wrong key fails GCM's tag check rather than returning garbage.
 *
 * @param {string} payload
 * @param {RowBinding} binding
 */
export function decrypt(payload, binding) {
  const parts = String(payload).split(':');

  let aad;
  let fields;
  if (parts.length === 4 && parts[0] === PAYLOAD_VERSION) {
    aad = associatedData(binding);
    fields = parts.slice(1);
  } else if (parts.length === 3) {
    aad = legacyAssociatedData(binding);
    fields = parts;
  } else {
    throw new Error('Malformed payload');
  }

  const buffers = fields.map((part) => Buffer.from(part, 'hex'));
  for (const key of getKeys()) {
    try {
      return open(key, buffers, aad);
    } catch {
      // Wrong key for this payload; try the next one.
    }
  }

  throw new Error('Could not decrypt payload with any configured key');
}

/* --------------------------------------------- optional passphrase layer */

const SALT_LENGTH = 16;
// ~100 ms and ~16 MB per derivation: nothing for one reader, ruinous for a
// word list.
const SCRYPT_PARAMS = { N: 16_384, r: 8, p: 1 };

/**
 * How many scrypt derivations may run at once. They run on libuv's thread
 * pool, which also serves every file read (express.static included); with all
 * of its threads busy in scrypt, a burst of passphrase guesses stalls asset
 * delivery for everyone. Capped one below the pool size, so a thread is always
 * left for I/O. `npm run bench` measures the difference.
 */
const POOL_SIZE = envNumber('UV_THREADPOOL_SIZE', 4);
export const SCRYPT_CONCURRENCY = Math.max(
  1,
  Math.floor(envNumber('SCRYPT_CONCURRENCY', POOL_SIZE - 1))
);

/**
 * Derivations allowed to wait for a thread. Each takes ~100 ms and
 * SCRYPT_CONCURRENCY run at once, so the default of 64 is about two seconds of
 * work at the default cap. Beyond it a request is turned away (503, Retry-After)
 * instead of joining a queue that only grows while a burst lasts.
 */
const SCRYPT_QUEUE_LIMIT = Math.max(1, Math.floor(envNumber('SCRYPT_QUEUE_LIMIT', 64)));

const deriveKey = limitConcurrency(
  SCRYPT_CONCURRENCY,
  /**
   * @param {string} passphrase
   * @param {Buffer} salt
   * @returns {Promise<Buffer>}
   */
  (passphrase, salt) =>
    new Promise((resolve, reject) => {
      crypto.scrypt(String(passphrase).normalize('NFKC'), salt, 32, SCRYPT_PARAMS, (error, key) =>
        error ? reject(error) : resolve(key)
      );
    }),
  { maxWaiting: SCRYPT_QUEUE_LIMIT }
);

/** Derivations running and queued right now, for the metrics endpoint. */
export const scryptLoad = () => deriveKey.load();

/**
 * Seals the message under a key derived from the passphrase, then seals that
 * with the server layer. Holding SECRET_KEY then yields only the inner
 * ciphertext. The inner layer needs no binding of its own: it cannot be moved
 * without the outer one.
 *
 * Rejects with QueueFullError when too many derivations are waiting, and with
 * the signal's reason if it aborts first; in both cases scrypt never ran.
 *
 * @param {string} plaintext
 * @param {string} passphrase
 * @param {RowBinding} binding
 * @param {AbortSignal} [signal] aborts the wait for a thread, e.g. when the
 *   client has gone
 * @returns {Promise<string>} a server payload wrapping "salt:iv:authTag:ciphertext"
 */
export async function encryptWithPassphrase(plaintext, passphrase, binding, signal) {
  // Validated before the expensive part.
  associatedData(binding);

  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = await deriveKey.withSignal(signal, passphrase, salt);
  const inner = [salt.toString('hex'), ...seal(key, plaintext, null)].join(':');

  return encrypt(inner, binding);
}

/**
 * Removes the passphrase layer from what decrypt() returned. Rejects on a
 * wrong passphrase, which the caller counts as a failed attempt; kept apart
 * from decrypt() so the two failures can be told apart.
 *
 * QueueFullError and an aborted signal are not wrong passphrases: nothing was
 * tested, so callers must not count them as attempts.
 *
 * @param {string} inner
 * @param {string} passphrase
 * @param {AbortSignal} [signal]
 */
export async function openPassphraseLayer(inner, passphrase, signal) {
  const parts = String(inner).split(':');
  if (parts.length !== 4) {
    throw new Error('Malformed passphrase payload');
  }

  const [salt, ...fields] = parts.map((part) => Buffer.from(part, 'hex'));
  return open(await deriveKey.withSignal(signal, passphrase, salt), fields, null);
}
