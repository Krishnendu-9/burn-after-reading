# 0004. SQLite for secrets and rate limits, no other service

Accepted · 2026-08-11

## Context

The app stores small, short-lived rows: 10,000 at most by default, each gone
within a week. It also needs rate limits that survive a restart and are shared
by every process, which the default in-memory store doesn't provide. The usual
answer is Postgres plus Redis, which means two extra services to run, secure and
back up for a tool whose job is to keep as little as possible.

## Decision

Use one SQLite file (better-sqlite3, WAL mode) for both the secrets and the
rate-limit counters. Every read-then-write runs in an immediate transaction.
`secure_delete` is on, and the hourly sweep truncates the write-ahead log.

## Consequences

- One process, one volume, one file to protect. `docker compose up` is the whole
  deployment.
- better-sqlite3 is synchronous, so queries run on the event loop. They take
  microseconds on an indexed table this size. The slow work (scrypt) runs on the
  thread pool.
- Several processes on one machine can share the file. The race tests check
  this with separate connections from separate threads; separate processes use
  the same SQLite locking. Several *machines* cannot share it.

## How this would scale

Put storage behind an interface with the same three operations (insert within
a ceiling, burn, count an attempt). In Postgres, the burn becomes
`DELETE … WHERE token = $1 AND expires_at > now() RETURNING …` after the
unseal. The `DELETE` still decides the winner
([0002](0002-delete-decides-the-winner.md)). Rate limits would move to Redis
(`INCR` plus `EXPIRE`). Nothing in the cryptography changes.

## Alternatives

- **Postgres and Redis now.** Built for a load this project doesn't have.
- **In-memory only.** A restart would lose every secret and reset every limit.
