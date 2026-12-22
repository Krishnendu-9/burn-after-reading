# 0008. Long-lived secrets get only part of the storage ceiling

Accepted · 2026-12-22

## Context

The table has a ceiling (`MAX_SECRETS`, 10,000 rows by default) so that the
disk never fills. Creates are rate limited per address: 20 per 15 minutes and
100 per day. That bounds one address, not a crowd. At 100 week-long secrets a
day, 15 addresses fill the whole ceiling, and every create, from everyone,
then answers `503` until those rows expire, up to seven days later.

Addresses are cheap, and IPv6 ones cheapest. express-rate-limit counts an
IPv6 address by its /56 network by default, so one /48 allocation, which some
free tunnel services hand out, counts as 256 addresses: 25,600 creates a day,
enough to fill the ceiling within hours.

No per-address scheme stops many addresses. Without accounts, which the
project rules out ("no accounts" means nothing links a secret to a person),
there is nothing else to count. What can be bounded is how long a flood
keeps working after it stops.

## Decision

Two changes:

1. **Shares by lifetime** ([`src/db.js`](../../src/db.js), `LONG_LIVED_SHARES`).
   Rows still alive 24 hours from now may hold at most a quarter of the
   ceiling; rows alive one hour from now, at most three quarters. A new row is
   checked against every horizon it outlives, in the same transaction as the
   insert. The last quarter can only ever hold secrets that expire within the
   hour.
2. **Creates counted per /48** ([`src/limits.js`](../../src/limits.js)). One
   allocation is one budget. Reads stay at the default /56.

The share is measured by remaining life, not by the expiry the sender chose,
so a week-long secret with half a day left counts as a short one. What the
shares bound is storage committed into the future, which is exactly what
decides how long a lockout lasts.

## Consequences

- Filling the long-lived shares blocks only the 1-day and 1-week options. The
  page says so ("choose a shorter expiry"), and 1-hour secrets keep working.
- Blocking 1-hour secrets too means keeping a quarter of the ceiling full of
  rows that each last an hour: 2,500 creates an hour at the default ceiling,
  60,000 a day, which at 100 per /48 is 600 separate /48s, sustained. When it
  stops, everything is back within the hour.
- A /48 shared by many people (a university, a large office) shares one create
  budget. The cost is a `429` for its heaviest users; the alternative is one
  person filling storage for everyone.
- Under normal load nothing changes: the shares only matter once a quarter of
  the ceiling is taken by week-long secrets.

## Alternatives

- **One global create budget.** Converts a storage flood into a rate flood that
  locks everyone out just the same, only for 15 minutes at a time.
- **Proof of work on create.** Raises the cost per create for everyone,
  including people on slow phones, and is a protocol change for every client
  (the CLI too). Worth revisiting if the shares are ever seen being exhausted.
- **A bigger ceiling.** Moves the line without changing what can reach it; and
  the worst-case disk use grows with it (up to about 160 KB per row, for the
  longest end-to-end secret with a passphrase; see the README).
- **Evict the oldest secrets when full.** Destroys secrets someone is relying
  on, silently. Never.
