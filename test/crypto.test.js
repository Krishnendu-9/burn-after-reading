import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const KEY = crypto.randomBytes(32).toString('hex');
process.env.SECRET_KEY = KEY;

const { encrypt, decrypt } = await import('../src/crypto.js');

// Payloads are bound to the row they are stored in.
const TOKEN = '3f0c6a1e-8b7d-4c2a-9e5f-1a2b3c4d5e6f';
const OTHER_TOKEN = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';
const ROW = {
  token: TOKEN,
  expiresAt: '2026-11-24 12:00:00',
  requiresPassphrase: false,
  clientEncrypted: true
};

test('round-trips a message unchanged', () => {
  const message = 'correct horse battery staple';
  assert.equal(decrypt(encrypt(message, ROW), ROW), message);
});

test('round-trips multi-line text and non-ASCII characters', () => {
  const message = 'line one\nline two\t🔥 café — ünïcode';
  assert.equal(decrypt(encrypt(message, ROW), ROW), message);
});

test('uses a fresh IV, so the same plaintext never produces the same ciphertext', () => {
  const a = encrypt('same input', ROW);
  const b = encrypt('same input', ROW);

  assert.notEqual(a, b);
  assert.equal(decrypt(a, ROW), decrypt(b, ROW));
});

test('stores payloads as v2:iv:authTag:ciphertext', () => {
  const parts = encrypt('anything', ROW).split(':');

  assert.equal(parts.length, 4);
  assert.equal(parts[0], 'v2');
  assert.equal(Buffer.from(parts[1], 'hex').length, 12); // 96-bit GCM nonce
  assert.equal(Buffer.from(parts[2], 'hex').length, 16); // auth tag
});

test('rejects a tampered ciphertext instead of returning altered plaintext', () => {
  const [version, iv, tag, ciphertext] = encrypt('transfer $10', ROW).split(':');

  const bytes = Buffer.from(ciphertext, 'hex');
  bytes[bytes.length - 1] ^= 0xff;

  assert.throws(() => decrypt(`${version}:${iv}:${tag}:${bytes.toString('hex')}`, ROW));
});

test('rejects a forged auth tag', () => {
  const [version, iv, , ciphertext] = encrypt('transfer $10', ROW).split(':');
  const forged = crypto.randomBytes(16).toString('hex');

  assert.throws(() => decrypt(`${version}:${iv}:${forged}:${ciphertext}`, ROW));
});

test('rejects a malformed payload', () => {
  assert.throws(() => decrypt('not-a-payload', ROW), /Malformed payload/);
  assert.throws(() => decrypt('only:two', ROW), /Malformed payload/);
  assert.throws(() => decrypt('v3:a:b:c', ROW), /Malformed payload/);
});

/* --------------------------------------------------------- row binding */

test('a payload only decrypts in the row it was written for', () => {
  const payload = encrypt('bound to one row', ROW);

  assert.equal(decrypt(payload, ROW), 'bound to one row');
  assert.throws(() => decrypt(payload, { ...ROW, token: OTHER_TOKEN }), /any configured key/);
});

test('changing any bound column makes the payload unreadable', () => {
  const payload = encrypt('bound to its metadata', ROW);
  const edits = {
    'a later expiry': { expiresAt: '2026-12-01 12:00:00' },
    'the passphrase flag set': { requiresPassphrase: true },
    'the end-to-end flag cleared': { clientEncrypted: false }
  };

  for (const [label, edit] of Object.entries(edits)) {
    assert.throws(() => decrypt(payload, { ...ROW, ...edit }), /any configured key/, label);
  }
});

test('encrypting or decrypting without a complete binding is refused', () => {
  const payload = encrypt('anything', ROW);

  assert.throws(() => encrypt('unbound'), /bound to a token/);
  assert.throws(() => encrypt('unbound', { ...ROW, token: '' }), /bound to a token/);
  assert.throws(() => encrypt('unbound', { ...ROW, expiresAt: 'tomorrow' }), /expiry/);
  assert.throws(() => encrypt('unbound', { ...ROW, clientEncrypted: 1 }), /flags/);
  assert.throws(() => decrypt(payload), /bound to a token/);
});

/** A version 1 payload: iv:tag:ciphertext, bound to the token alone. */
function v1Payload(plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(KEY, 'hex'), iv);
  if (aad) cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((b) => b.toString('hex')).join(':');
}

test('version 1 payloads, bound to the token only, still read in their own row', () => {
  // Secrets waiting when v2 is deployed must survive the deploy.
  const legacy = v1Payload('written by v1', TOKEN);

  assert.equal(decrypt(legacy, ROW), 'written by v1');
  assert.throws(() => decrypt(legacy, { ...ROW, token: OTHER_TOKEN }), /any configured key/);
});

test('a v2 payload cannot be downgraded to v1 by dropping its prefix', () => {
  const stripped = encrypt('bound to everything', ROW).split(':').slice(1).join(':');

  assert.throws(() => decrypt(stripped, ROW), /any configured key/);
});

test('payloads with no binding at all are rejected', () => {
  // The format from before token binding: valid under the key, no associated data.
  assert.throws(() => decrypt(v1Payload('written before binding', null), ROW), /any configured key/);
});

test('cannot decrypt with a different key', async () => {
  const payload = encrypt('secret under key A', ROW);

  // A fresh module instance picks up the new key, since the old one is cached.
  process.env.SECRET_KEY = crypto.randomBytes(32).toString('hex');
  const other = await import(`../src/crypto.js?key=b`);

  assert.throws(() => other.decrypt(payload, ROW), /any configured key/);
});

/* ------------------------------------------------------------ key rotation */

test('a rotated key still reads secrets written under the old one', async () => {
  const oldKey = crypto.randomBytes(32).toString('hex');
  const newKey = crypto.randomBytes(32).toString('hex');
  const message = 'written before the rotation';

  process.env.SECRET_KEY = oldKey;
  delete process.env.SECRET_KEY_PREVIOUS;
  const before = await import('../src/crypto.js?rotate=before');
  const payload = before.encrypt(message, ROW);

  // Rotate: new key becomes primary, old one is kept for reading only.
  process.env.SECRET_KEY = newKey;
  process.env.SECRET_KEY_PREVIOUS = oldKey;
  const after = await import('../src/crypto.js?rotate=after');

  assert.equal(after.decrypt(payload, ROW), message, 'old secret should still be readable');

  // Anything written now uses the new key, so a process holding only the new key
  // can read it — which is what lets the old key be dropped later.
  const fresh = after.encrypt('written after the rotation', ROW);
  process.env.SECRET_KEY = newKey;
  delete process.env.SECRET_KEY_PREVIOUS;
  const newOnly = await import('../src/crypto.js?rotate=newonly');

  assert.equal(newOnly.decrypt(fresh, ROW), 'written after the rotation');
  assert.throws(() => newOnly.decrypt(payload, ROW), /any configured key/);
});

test('several previous keys can be listed at once', async () => {
  const keyA = crypto.randomBytes(32).toString('hex');
  const keyB = crypto.randomBytes(32).toString('hex');
  const keyC = crypto.randomBytes(32).toString('hex');

  process.env.SECRET_KEY = keyA;
  delete process.env.SECRET_KEY_PREVIOUS;
  const underA = (await import('../src/crypto.js?multi=a')).encrypt('from key A', ROW);

  process.env.SECRET_KEY = keyC;
  process.env.SECRET_KEY_PREVIOUS = `${keyB}, ${keyA}`;
  const multi = await import('../src/crypto.js?multi=c');

  assert.equal(multi.decrypt(underA, ROW), 'from key A');
});

test('a malformed previous key is rejected loudly, naming which one', async () => {
  process.env.SECRET_KEY = crypto.randomBytes(32).toString('hex');
  process.env.SECRET_KEY_PREVIOUS = 'not-a-valid-key';
  const broken = await import('../src/crypto.js?badprev=1');

  assert.throws(() => broken.encrypt('anything', ROW), /SECRET_KEY_PREVIOUS\[0\]/);

  delete process.env.SECRET_KEY_PREVIOUS;
});

test('a key with a stray character is rejected, not quietly truncated', async () => {
  // Buffer.from(…, 'hex') stops at the first non-hex character and drops a
  // trailing odd one, so both of these used to pass as 32-byte keys.
  const good = crypto.randomBytes(32).toString('hex');
  const cases = [`${good}0`, `${good.slice(0, 63)}z`];

  for (const [index, bad] of cases.entries()) {
    process.env.SECRET_KEY = bad;
    const broken = await import(`../src/crypto.js?stray=${index}`);

    assert.throws(() => broken.encrypt('anything', ROW), (error) => {
      assert.match(error.message, /64 hex characters/);
      assert.ok(!error.message.includes(bad.slice(0, 16)), 'the key is never echoed');
      return true;
    });
  }

  process.env.SECRET_KEY = KEY;
});

test('the key can come from a file, as Docker and Kubernetes secrets provide it', async () => {
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bar-keyfile-'));
  const file = path.join(dir, 'secret_key');

  try {
    fs.writeFileSync(file, `${KEY}\n`);
    delete process.env.SECRET_KEY;
    process.env.SECRET_KEY_FILE = file;
    const fromFile = await import('../src/crypto.js?keyfile=1');

    // Same key, so it reads what the variable-configured module wrote.
    assert.equal(fromFile.decrypt(encrypt('via a file', ROW), ROW), 'via a file');

    // Both at once is ambiguous, and refused.
    process.env.SECRET_KEY = KEY;
    const both = await import('../src/crypto.js?keyfile=both');
    assert.throws(() => both.encrypt('anything', ROW), /Set only one/);
  } finally {
    delete process.env.SECRET_KEY_FILE;
    process.env.SECRET_KEY = KEY;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/* ------------------------------------------- edges Stryker found untested */

test('each part of the binding is checked on its own', () => {
  // Every condition in the binding's validation, one at a time.
  assert.throws(() => encrypt('x', { ...ROW, requiresPassphrase: 'yes' }), /flags/);
  assert.throws(() => encrypt('x', { ...ROW, expiresAt: 1_800_000_000 }), /expiry/);
  // The expiry must be the stored text exactly: nothing before it, nothing after.
  assert.throws(() => encrypt('x', { ...ROW, expiresAt: `x${ROW.expiresAt}` }), /expiry/);
  assert.throws(() => encrypt('x', { ...ROW, expiresAt: `${ROW.expiresAt}x` }), /expiry/);
});

test('a version 1 payload still needs a token to be read against', () => {
  const legacy = v1Payload('written by v1', TOKEN);

  assert.throws(() => decrypt(legacy, undefined), /bound to a token/);
  assert.throws(() => decrypt(legacy, { ...ROW, token: '' }), /bound to a token/);
  assert.throws(() => decrypt(legacy, { ...ROW, token: 42 }), /bound to a token/);
});

test('a payload with the v2 prefix but too many parts is malformed', () => {
  assert.throws(() => decrypt(`${encrypt('x', ROW)}:00`, ROW), /Malformed payload/);
});

test('a malformed passphrase layer is reported as such, not as a wrong passphrase', async () => {
  const { openPassphraseLayer } = await import('../src/crypto.js');
  await assert.rejects(openPassphraseLayer('aa:bb:cc', 'any passphrase'), /Malformed passphrase payload/);
});

test('a bad binding is refused before any scrypt work starts', async () => {
  const { encryptWithPassphrase, scryptLoad } = await import('../src/crypto.js');

  const pending = encryptWithPassphrase('x', 'a passphrase', { ...ROW, token: '' });
  // Checked synchronously: a derivation would already count as running here.
  assert.deepEqual(scryptLoad(), { running: 0, waiting: 0 });
  await assert.rejects(pending, /bound to a token/);
});

test('scrypt is capped one below the thread pool by default', async (t) => {
  if (process.env.UV_THREADPOOL_SIZE || process.env.SCRYPT_CONCURRENCY) {
    t.skip('the environment sets the pool or the cap');
    return;
  }
  const { SCRYPT_CONCURRENCY } = await import('../src/crypto.js');
  assert.equal(SCRYPT_CONCURRENCY, 3);
});

test('a missing or malformed SECRET_KEY stops checkKeys() with a fixable message', async () => {
  try {
    delete process.env.SECRET_KEY;
    const none = await import('../src/crypto.js?checkkeys=none');
    assert.throws(() => none.checkKeys(), /SECRET_KEY is not set/);

    // The length is reported when it is wrong; when it is right, the characters are.
    process.env.SECRET_KEY = KEY.slice(0, 63);
    const short = await import('../src/crypto.js?checkkeys=short');
    assert.throws(() => short.checkKeys(), /\(got 63\)/);

    process.env.SECRET_KEY = `${KEY.slice(0, 63)}g`;
    const notHex = await import('../src/crypto.js?checkkeys=nothex');
    assert.throws(() => notHex.checkKeys(), /some of them not hex/);
  } finally {
    process.env.SECRET_KEY = KEY;
  }
});
