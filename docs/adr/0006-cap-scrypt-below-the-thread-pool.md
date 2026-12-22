# 0006. scrypt never takes the last thread-pool thread

Accepted · 2026-11-23

## Context

scrypt runs asynchronously so that it doesn't block the event loop. It runs on
libuv's thread pool, which has 4 threads by default, and that pool also serves
every file read, including `express.static`. A burst of passphrase attempts,
each within its own address's rate limit, can occupy every thread, and static
assets then queue behind ~100 ms derivations.

Measured with `npm run bench` (16 concurrent wrong passphrases, pool of 4),
latency for the bundled stylesheet. Ranges span two runs on each platform.

| Platform | scrypt | Idle p50 | Under load p50 | Under load p99 | scrypt/s |
| --- | --- | --- | --- | --- | --- |
| Windows, 12 CPUs | may use all 4 threads | 2.0–2.6 ms | 104–231 ms | 128–1150 ms | 16–39 |
| | capped at 3 | 1.3–3.3 ms | 3.2–6.7 ms | 10–39 ms | 14–24 |
| Linux (Docker, `node:22-trixie-slim`) | may use all 4 threads | 10.1–12.5 ms | 100–132 ms | 156–241 ms | 34–47 |
| | capped at 3 | 8.2–12.7 ms | 14–18 ms | 38–88 ms | 32–41 |

The Linux runs read the code over a bind mount from the Windows host, which
slows every file read and explains their higher idle baseline. CI's `bench`
job reruns this on a native Linux runner and posts the table to the run's
summary.

## Decision

A small FIFO semaphore ([`src/concurrency.js`](../../src/concurrency.js))
lets at most `UV_THREADPOOL_SIZE - 1` derivations run at once (3 by default).
Further calls wait in arrival order, in JavaScript rather than in libuv's
queue. `SCRYPT_CONCURRENCY` overrides the cap. `/metrics` exposes the number
running and waiting.

Amended 2026-12-22: the queue is bounded. At most `SCRYPT_QUEUE_LIMIT` calls
(64 by default, about two seconds of work at the default cap) may wait; one
more is refused at once, and the request answers `503` with `Retry-After`. A
reveal refused this way costs no passphrase attempt, since nothing was tested.
A request whose client disconnects while it waits leaves the queue without
running.

## Consequences

- One thread is always free for I/O. Under a burst, asset p50 stayed close to
  its idle value (3–18 ms) instead of rising past 100 ms.
- Fewer guesses per second get through under a burst. For this app, that's a
  benefit.
- A finishing call hands its slot straight to the next waiter, so a call
  arriving in between can't push the count over the cap. There's a test for
  this.
- Unbounded, the queue made every passphrase request wait longer for as long
  as a burst spread over many addresses lasted, and kept deriving keys for
  clients that had given up. Bounded, the wait has a ceiling and the excess
  is told to come back, without losing anything (`test/busy.test.js`).

## Alternatives

- **Raise `UV_THREADPOOL_SIZE`.** More headroom, but enough concurrent guesses
  still fill every thread.
- **`scryptSync`.** Blocks the event loop for the full derivation, which is
  worse for everyone.
- **A worker-thread pool for scrypt.** Isolates it completely. More moving
  parts than a semaphore needs.
