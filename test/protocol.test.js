import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';

import { decryptMessage, passphraseVerifier } from '../src/client/e2e.js';

// The published vectors in docs/protocol.md. Each is checked twice: against
// e2e.js, which the browser and the CLI run, and against an independent
// derivation with node:crypto, so the file cannot simply agree with itself.
const vectors = JSON.parse(
  fs.readFileSync(new URL('../docs/protocol-vectors.json', import.meta.url), 'utf8')
);

const fromB64u = (text) => Buffer.from(text, 'base64url');

test('every message vector decrypts with e2e.js', async () => {
  for (const vector of vectors.messages) {
    assert.equal(await decryptMessage(vector.ciphertext, vector.key), vector.plaintext, vector.description);
  }
});

test('every message vector matches AES-256-GCM from node:crypto: iv ‖ ciphertext ‖ tag', () => {
  for (const vector of vectors.messages) {
    const cipher = crypto.createCipheriv('aes-256-gcm', fromB64u(vector.key), fromB64u(vector.iv));
    const sealed = Buffer.concat([
      fromB64u(vector.iv),
      cipher.update(vector.plaintext, 'utf8'),
      cipher.final(),
      cipher.getAuthTag()
    ]);
    assert.equal(sealed.toString('base64url'), vector.ciphertext, vector.description);
  }
});

test('every verifier vector matches e2e.js', async () => {
  for (const vector of vectors.verifiers) {
    assert.equal(await passphraseVerifier(vector.passphrase, vector.key), vector.verifier, vector.description);
  }
});

test('every verifier vector matches PBKDF2 from node:crypto', () => {
  const label = Buffer.from('burn-after-reading passphrase v1:', 'utf8');

  for (const vector of vectors.verifiers) {
    const derived = crypto.pbkdf2Sync(
      vector.passphrase.trim().normalize('NFKC'),
      Buffer.concat([label, fromB64u(vector.key)]),
      100_000,
      32,
      'sha256'
    );
    assert.equal(derived.toString('base64url'), vector.verifier, vector.description);
  }
});

test('a tampered vector is rejected rather than decrypted wrongly', async () => {
  const [vector] = vectors.messages;
  const bytes = fromB64u(vector.ciphertext);
  bytes[bytes.length - 1] ^= 0x01;

  await assert.rejects(decryptMessage(bytes.toString('base64url'), vector.key));
});
