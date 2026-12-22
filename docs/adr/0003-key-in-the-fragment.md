# 0003. The key lives in the URL fragment; the passphrase is sent as a stand-in

Accepted · 2026-09-27 (fragment key) · 2026-10-28 (stand-in)

## Context

The operator, or anyone with a copy of the database and `SECRET_KEY`, should
not be able to read secrets created in a browser. An optional passphrase should
protect a secret against someone who intercepts the link. And people reuse
passphrases, so the real one shouldn't reach the server even transiently.

## Decision

- The browser encrypts with a fresh AES-256-GCM key and puts that key after
  the `#`. Browsers never send the fragment, so the server stores ciphertext it
  cannot open. It still wraps that in its own `SECRET_KEY` layer.
- The passphrase is enforced on the server: a second scrypt-keyed layer, and
  five attempts before the secret is destroyed. Doing it only in the browser
  would let anyone holding the ciphertext guess offline, without limit.
- For an end-to-end secret, the browser sends a stand-in instead of the
  passphrase: PBKDF2-SHA256 of the passphrase, salted with the link's key. The
  server can't reverse it, and can't test guesses against it without the
  link.

The exact derivation is specified in [`docs/protocol.md`](../protocol.md).

## Consequences

- A stolen database plus `SECRET_KEY` yields only browser ciphertext for these
  secrets.
- Someone with the link but not the passphrase can destroy a protected secret
  with five requests. This is accepted on purpose: destruction is visible and a
  new link fixes it, whereas unlimited guessing ends in disclosure.
- The JavaScript that does the encryption comes from the server, so a
  malicious operator could ship a modified page. That limit applies to every
  web-delivered end-to-end tool; the CLI avoids it.
- The browser's global history records the full link, key included, before
  any script runs. See the [threat model](../threat-model.md#known-limitations).

## Alternatives

- **Server-side encryption only.** The operator could read everything.
- **A key derived from the passphrase alone.** No attempt limit, and a weak
  passphrase falls to offline guessing.
- **Sending the passphrase itself over TLS.** It would still reach the server
  process, and its memory, in plaintext.
