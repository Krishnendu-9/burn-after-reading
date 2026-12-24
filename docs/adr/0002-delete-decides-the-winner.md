# 0002. The `DELETE`, not a lock, decides who gets the secret

Accepted · 2026-09-27 · what happens after the winner is chosen:
[0007](0007-at-most-once.md)

## Context

"Readable only once" has to hold when several requests for the same link
arrive together: a double click, a prefetching browser, or an attacker racing
the recipient. Opening a passphrase-protected secret takes about 100 ms of
scrypt, which runs asynchronously on the thread pool, so a database lock can't
be held across it. The obvious version (`SELECT` the row; if it's found,
decrypt and return it, then delete it) gives the secret to every request that
arrived before the first `DELETE`.

## Decision

In `burnSecret()` ([`src/db.js`](../../src/db.js)), any number of callers may
read and decrypt the row at once. Each then runs
`DELETE … WHERE token = ? AND expires_at > now`, and only the caller whose
`DELETE` reports `changes === 1` is given the message. SQLite executes that
statement atomically, so exactly one caller sees the change.

A wrong passphrase deletes nothing. It increments the attempt counter in an
immediate transaction, so two simultaneous wrong guesses count as two.

The limit counts wrong guesses, not guesses being checked. A guess reads the
row before its scrypt runs, so guesses already running when the fifth wrong
one is counted still finish. None of them can be delivered after that, because
the row is gone, but one that finishes just before can. With
`SCRYPT_CONCURRENCY` guesses checked at once (3 by default), someone who holds
the link can therefore try at most 4 + `SCRYPT_CONCURRENCY` passphrases (7 by
default), not 5. Reserving an attempt before scrypt would make it exactly 5,
but it would also answer the sixth of six simultaneous correct readers "busy"
instead of "gone". The small margin is kept, and stated here.

## Consequences

- One reader, however many arrive together, with no lock held across `await`.
- Losers may have done the decryption work for nothing. That only costs time,
  because they are never handed the plaintext.
- [`test/race.test.js`](../../test/race.test.js) runs eight worker threads,
  each with its own SQLite connection, against one row. With the naive version,
  that test saw between 4 and 8 readers on every run; with this one it sees 1.

## Alternatives

- **`SELECT … FOR UPDATE` or an application mutex.** SQLite has no row locks,
  an in-process mutex does nothing across processes, and either would be held
  across the scrypt wait.
- **`DELETE … RETURNING` first, then decrypt.** Atomic, but a wrong passphrase
  would already have destroyed the secret. That's the opposite of what the
  attempt limit promises.
