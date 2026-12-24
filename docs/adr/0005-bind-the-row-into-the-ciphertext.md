# 0005. The row's columns are GCM associated data

Accepted · 2026-10-23 (token) · 2026-11-23 (expiry and flags)

## Context

GCM authenticates the payload, but a row has other columns: `token`,
`expires_at`, `requires_passphrase`, `client_encrypted`, `attempts`. Someone
who can write to the database but doesn't have `SECRET_KEY` could:

- copy a victim's payload into a row whose link they hold, and read it there
  while the victim's row stays untouched;
- move `expires_at` forward, so an unread secret outlives the expiry its
  sender chose;
- flip a flag, so a secret is shown wrongly or destroyed.

## Decision

Server payloads are `v2:iv:tag:ciphertext`. Their associated data is a fixed
label, the token, `expires_at` exactly as stored, and both flags. The expiry
is now computed in JavaScript instead of by SQLite, because it has to be known
before the row is encrypted.

`attempts` is not bound. A writer can always restore its starting value of
zero, so binding it would prove nothing. The limit on attempts holds against
online guessing, not against someone who can write to the database.

Version 1 payloads (bound to the token only) were still read at first, so that
secrets already waiting would survive the deploy. The service was never
deployed with v1 data, so that fallback was removed on 2026-12-25: a payload
without the `v2:` prefix is now refused as malformed.

## Consequences

- Any of those edits makes the secret fail to decrypt. It reports as
  "unreadable" (a `500`), and nothing is disclosed or silently extended.
- A v2 payload can't be passed off as v1 by stripping its prefix: without the
  prefix it is refused. There's a test for exactly this.
- A changed column looks the same as a changed key: the operator sees one log
  line, and the secret's row is kept.

## Alternatives

- **An HMAC over the row in its own column.** Same protection, plus a second
  key and a second check that could get out of step with the encryption.
- **Break v1 outright**, as the token-binding change did. Simpler, but it would
  destroy up to a week of unread secrets on deploy.
