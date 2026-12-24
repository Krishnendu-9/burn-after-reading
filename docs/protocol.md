# Protocol

What a client must do to create and open secrets that interoperate with the web
page and the CLI. The reference implementation is
[`src/client/e2e.js`](../src/client/e2e.js), which both of them run.
[`protocol-vectors.json`](protocol-vectors.json) holds test vectors, which
[`test/protocol.test.js`](../test/protocol.test.js) checks against `e2e.js` and,
independently, against `node:crypto`.

Encoding: **base64url** means RFC 4648 §5 with the `=` padding removed. Text is
UTF-8.

## The link

```
https://<origin>/s/<token>#<key>
```

- `token`: a lowercase UUID v4, chosen by the server.
- `key`: 32 random bytes, base64url (43 characters), chosen by the client.
  Browsers never send the fragment, so it never reaches the server or its logs.

A link without `#<key>` belongs to a secret the server encrypted itself (it was
created with `message` rather than `ciphertext`).

## Encrypting a message

1. Generate a 256-bit key and a 96-bit IV, both from a CSPRNG. Never reuse an
   IV with the same key; a fresh key per message makes that automatic.
2. Encrypt the UTF-8 message with AES-256-GCM, 128-bit tag, no associated data.
3. `ciphertext = base64url(iv ‖ encrypted ‖ tag)`. WebCrypto already appends the
   tag to its output.

Decryption reverses this; a failed tag check means a wrong key or tampering,
never a partial result.

The message may be at most 10,000 UTF-16 code units, the same rule as the
form's `maxlength`. The server can't count those inside ciphertext, so it
enforces the matching ciphertext ceiling instead.

## The passphrase stand-in

A passphrase is optional. For an end-to-end secret the client never sends it.
It sends this instead:

```
standIn = base64url( PBKDF2-HMAC-SHA256(
  password   = NFKC(trim(passphrase)),
  salt       = "burn-after-reading passphrase v1:" ‖ rawKeyBytes,
  iterations = 100000,
  length     = 32 bytes ) )
```

Salting with the link's key means the server can neither recover the
passphrase nor test guesses against the stand-in without the link. On its side,
the server wraps the payload in a second layer keyed by scrypt of whatever it
receives, and counts wrong attempts. Five wrong ones destroy the secret.

The passphrase must be at least 4 characters once trimmed. The stand-in is
always 43 characters, so the server can't check that rule itself; clients
must.

## HTTP API

All bodies are JSON. Clients that aren't browsers should send neither
`Sec-Fetch-Site` nor `Origin`. Browsers send `Sec-Fetch-Site`, and anything
other than `same-origin` is refused with `403`. Without it, an `Origin` other
than the server's own (including `null`) is refused the same way.

### Create: `POST /api/secrets`

| Field | Type | |
| --- | --- | --- |
| `ciphertext` | string | base64url, as above. The server can't read it. |
| `message` | string | Instead of `ciphertext`: plaintext the server encrypts itself, and so **could** read. |
| `ttlHours` | `1` · `24` · `168` | Optional; anything else means 24. A server in demo mode grants `1` whatever is asked. |
| `passphrase` | string | Optional. The stand-in for `ciphertext`, the passphrase itself for `message`. |

`201` →

```json
{ "token": "…", "url": "https://<origin>/s/<token>", "expiresInHours": 24,
  "protected": false, "endToEnd": true }
```

The client appends `#<key>` to `url` itself, and should report the expiry from
`expiresInHours`, which is what was granted. Errors are `{ "error": "…" }`, with
`400` (malformed), `403` (from another site, as above), `413` (too long), `429`
(rate limited: 20 per 15 minutes and 100 per day per address, counting an IPv6
address by its /48) or `503`. A `503` carries `Retry-After` and means one of:

- storage is full;
- storage for secrets that last this long is full, but a shorter `ttlHours`
  may still fit ([ADR 0008](adr/0008-reserve-storage-for-short-lived-secrets.md));
- too many passphrases are being processed; nothing was stored.

Request bodies are limited to 64 KB of JSON.

### Reveal: `POST /api/secrets/<token>/reveal`

Body: `{ "passphrase": "…" }`, or `{}` when there is none. **This destroys the
secret.** If a protected secret is revealed without its passphrase, that counts
as a wrong attempt.

| Status | Body | Meaning |
| --- | --- | --- |
| `200` | `{ "status": "ok", "endToEnd": true, "ciphertext": "…", "createdAt": "…Z" }` | Decrypt `ciphertext` with the link's key. Deleted on the server. |
| `200` | `{ "status": "ok", "endToEnd": false, "message": "…", "createdAt": "…Z" }` | Plaintext, for a secret created with `message`. |
| `401` | `{ "status": "locked", "attemptsLeft": 3, "error": "…" }` | Passphrase missing or wrong. Still unread. |
| `404` | `{ "status": "exhausted", "error": "…" }` | That was the fifth wrong passphrase; destroyed. |
| `404` | `{ "status": "gone", "error": "…" }` | Already read, expired, or never existed. Deliberately indistinguishable. |
| `500` | `{ "status": "unreadable", "error": "…" }` | The server can't decrypt it (its key changed). Not used up. |
| `503` | `{ "status": "busy", "error": "…" }` | Too many passphrases are being checked. Not used up, and no attempt counted. Retry after `Retry-After` seconds. |
| `429` | `{ "error": "…" }` | Rate limited (60 per 15 minutes per address). |

`GET /s/<token>` and `POST /s/<token>` are the browser's version of the same
steps. The `GET` never reads the secrets table, so it says nothing about whether a
secret exists. Other spellings of the address, and addresses with anything
after the token, redirect to `/s/<token>`; the fragment survives a redirect.

### Operations

- `GET /healthz`: `200 {"status":"ok"}` while the database answers, `503` when it
  doesn't. Not rate limited.
- `GET /metrics`: Prometheus text format, only when the server sets
  `METRICS_TOKEN`, and only with `Authorization: Bearer <METRICS_TOKEN>`.

## What the server stores

The client never needs this, but it explains the guarantees. Every payload is
sealed again with the server's `SECRET_KEY` (AES-256-GCM) as
`v2:iv:tag:ciphertext` in hex. The associated data binds it to its row's
token, expiry and flags, so a payload copied to another row, given a later
expiry, or with a flag flipped fails to decrypt. See
[`src/crypto.js`](../src/crypto.js).
