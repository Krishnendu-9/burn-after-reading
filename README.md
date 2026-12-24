# 🔥 Burn After Reading

[![CI](https://github.com/Krishnendu-9/burn-after-reading/actions/workflows/ci.yml/badge.svg)](https://github.com/Krishnendu-9/burn-after-reading/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Krishnendu-9/burn-after-reading/actions/workflows/codeql.yml/badge.svg)](https://github.com/Krishnendu-9/burn-after-reading/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Krishnendu-9/burn-after-reading/badge)](https://scorecard.dev/viewer/?uri=github.com/Krishnendu-9/burn-after-reading)

Share a password, API key, or note through a link that can be read **only once**.
It's encrypted in your browser (or the CLI) before it's sent, the key travels
only in the link's `#fragment`, and the server deletes the row the moment it's
read. Unread secrets expire after 1 hour, 1 day or 7 days.

![Creating a one-time link, revealing the secret once, then reopening the same link to find it self-destructed.](docs/images/demo.gif)

**Stack:** Node.js · Express 5 · better-sqlite3 · WebCrypto · EJS · Tailwind CSS 4 · Vite ·
node:test · Playwright · TypeScript (`checkJs`)

## Engineering highlights

Each claim links to the code that does it and the test that proves it.

| | What | Where | Proven by |
| --- | --- | --- | --- |
| 🏁 | **At most one reader, even under concurrency.** The `DELETE`, not the `SELECT`, decides who gets the secret, so no lock is held across the async scrypt. Delivery is at most once by design: a secret can be lost, never read twice. | [`burnSecret`](src/db.js) · [ADR 0002](docs/adr/0002-delete-decides-the-winner.md) · [ADR 0007](docs/adr/0007-at-most-once.md) | 8 threads racing one row: [`race.test.js`](test/race.test.js) |
| 🙈 | **No read receipts, safe from link previews.** `GET` never reads the secrets table, so live, burned and invented links look identical; only a `POST` burns. | [`app.js`](src/app.js) · [ADR 0001](docs/adr/0001-two-step-reveal.md) | [`burn.test.js`](test/burn.test.js) |
| 🔑 | **The server never sees the key or the passphrase.** The key stays in `#fragment`; the passphrase becomes a PBKDF2 stand-in salted with the key, while the server still enforces 5 attempts. | [`e2e.js`](src/client/e2e.js) · [ADR 0003](docs/adr/0003-key-in-the-fragment.md) | Request bodies checked in Chromium, Firefox and WebKit: [`reveal.spec.js`](browser/reveal.spec.js) |
| 🧷 | **Tamper-evident rows.** Token, expiry and flags are GCM associated data, so a moved payload, an extended expiry or a flipped flag fails to decrypt. | [`crypto.js`](src/crypto.js) · [ADR 0005](docs/adr/0005-bind-the-row-into-the-ciphertext.md) | [`crypto.test.js`](test/crypto.test.js) |
| 📏 | **A measured bottleneck, fixed.** A burst of passphrase guesses filled libuv's 4-thread pool and stalled static files (p50 100–230 ms). Capping scrypt one below the pool brought that to 3–18 ms. The queue behind it is bounded, and a guess turned away costs no attempt. | [`concurrency.js`](src/concurrency.js) · [ADR 0006](docs/adr/0006-cap-scrypt-below-the-thread-pool.md) | `npm run bench` · [`concurrency.test.js`](test/concurrency.test.js) · [`busy.test.js`](test/busy.test.js) |
| 🌊 | **A flood can't lock everyone out.** Long-lived secrets may use only part of the storage ceiling, so 1-hour secrets keep working while it lasts and everything recovers within the hour after. IPv6 creates are counted per /48. | [`db.js`](src/db.js) · [ADR 0008](docs/adr/0008-reserve-storage-for-short-lived-secrets.md) | [`burn.test.js`](test/burn.test.js) · [`api.test.js`](test/api.test.js) |
| 📜 | **A real protocol.** A written spec with test vectors, checked against both WebCrypto and an independent `node:crypto` implementation, and a CLI that interoperates with the web page. | [`protocol.md`](docs/protocol.md) · [`cli/bar.js`](cli/bar.js) | [`protocol.test.js`](test/protocol.test.js) · [`cli.test.js`](test/cli.test.js) |

Plus a strict CSP with **Trusted Types**, tokens redacted from every log line,
and timeouts against slow clients. CI type-checks, gates coverage and
**mutation score**, runs three browsers with WCAG checks, CodeQL and OpenSSF
Scorecard, and scans a distroless, read-only Docker image with Trivy.

## How a secret moves

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender's browser
    participant API as Server
    participant DB as SQLite
    participant R as Recipient's browser

    S->>S: key = random 256 bits<br/>ciphertext = AES-GCM(key, message)
    S->>API: POST /api/secrets { ciphertext, stand-in? }
    API->>API: seal again with SECRET_KEY,<br/>bound to token, expiry, flags
    API->>DB: INSERT row
    API-->>S: /s/TOKEN
    S->>S: link = /s/TOKEN#KEY (the fragment is never sent)
    S-->>R: link, over any channel
    R->>API: GET /s/TOKEN
    API-->>R: same page for every token (no DB read)
    R->>R: move #key from the URL into sessionStorage
    R->>API: POST /s/TOKEN (stand-in, if protected)
    API->>DB: SELECT, unseal, DELETE: one winner
    API-->>R: ciphertext
    R->>R: decrypt with key, then delete it from storage
```

## Quick start

Requires Node.js 22.12 or newer.

```bash
npm install
npm run keygen          # prints a SECRET_KEY line
cp .env.example .env    # paste the key in
npm run dev             # builds once, then watches: http://localhost:3000
```

On npm 10, better-sqlite3 compiles from source, which needs Python and a C++
toolchain; without them, `npm install --ignore-scripts` works. For production:
`npm run build`, set `NODE_ENV=production`, then `npm start`.

From the command line, sharing the web page's encryption code:

```bash
echo "db password: hunter2" | node cli/bar.js send --server http://localhost:3000 --ttl 1h
node cli/bar.js read 'http://localhost:3000/s/1c6e…#Qm9v…'
```

`--passphrase` prompts without echoing, or reads `BAR_PASSPHRASE`; it's never
taken as an argument, where the process list would show it.

## Testing

| Command | What it runs |
| --- | --- |
| `npm test` | About 200 tests on Node's built-in runner: HTTP routes, crypto, races, load shedding, the CLI, protocol vectors |
| `npm run test:browser` | Playwright in Chromium, Firefox and WebKit against the real server, plus axe-core WCAG 2.1 AA checks in light and dark mode |
| `npm run test:coverage` | The suite under c8, gated at 90% lines (currently ~96%) |
| `npm run test:mutation` | Stryker, gated at a 70% score (about 85% in CI on 22 December 2026); the report is in `reports/mutation/` |
| `npm run typecheck` · `npm run lint` | `tsc` over the JSDoc in strict mode; ESLint, which keeps `console` out of `src/` so logs go through the redactor |
| `npm run bench` · `npm run loadtest` | Asset latency during a burst of passphrase checks; requests per second for each kind of request |

Run `npx playwright install chromium firefox webkit` once before the browser tests.

**Performance.** One process on a laptop (i5-12450H, Node 26, 32 connections,
load generator on the same machine; ranges cover three runs), so treat these as a floor. CI posts Linux
numbers on every run.

| Request | Per second | p50 | p99 |
| --- | --- | --- | --- |
| Confirmation page | 870–1,220 | 24–35 ms | 51–73 ms |
| Create | 1,060–1,520 | 21–29 ms | 35–63 ms |
| Reveal, after its own create | 750–925 pairs | 15–18 ms | 39–87 ms |
| Passphrase reveal, after its own create | 16–25 pairs | 630–980 ms | 750–1,090 ms |

Passphrase reveals are slow on purpose: scrypt takes about 100 ms and at most
three run at once. For scaling past one machine, see
[ADR 0004](docs/adr/0004-sqlite-for-everything.md#how-this-would-scale).

## API

Wire format, status codes and test vectors: [`docs/protocol.md`](docs/protocol.md).

| Request | What happens |
| --- | --- |
| `POST /api/secrets` | Takes `ciphertext` (encrypted by the client) or plain `message`, plus optional `ttlHours` (1, 24 or 168) and `passphrase`. Returns `{ token, url, … }`. |
| `POST /api/secrets/:token/reveal` | The burn, answered in JSON, for API clients and the CLI. |
| `GET /s/:token` | The confirmation page. Never reads the secrets table. |
| `POST /s/:token` | The burn, from the confirmation form. |
| `GET /healthz` | `200 {"status":"ok"}` while the database answers, `503` when it doesn't. |
| `GET /metrics` | Prometheus counters, only with the `METRICS_TOKEN` bearer token. |

Both `POST` routes refuse cross-site requests (`Sec-Fetch-Site`, or `Origin`
on older browsers). Under load they answer `503` with `Retry-After`, and
nothing is stored or used up.

## Configuration

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | 32 bytes as 64 hex chars; `npm run keygen` makes one. Old keys go in `SECRET_KEY_PREVIOUS` for rotation. |
| `BASE_URL` | The public `https://` origin used to build links. |
| `TRUST_PROXY` | **Off by default. Set it (`1` behind one proxy) only if a proxy really is in front**, or clients can forge `X-Forwarded-For` and bypass every rate limit. |
| `MAX_SECRETS` | Stored-row ceiling, default `10000`. A row takes at most about 160 KB, so plan for 1.6 GB of disk at the default. |
| `DEMO_MODE` | `1` for a public demo: a banner on every page, and every secret expires within the hour. |

Every other variable, the rate limits and the image hardening are in
[`docs/deploy.md`](docs/deploy.md), along with two ready HTTPS setups (Caddy,
or a Cloudflare Tunnel). With Docker:

```bash
docker compose up -d --build   # reads your .env; SQLite lives in a volume
```

Serve it over HTTPS: browsers only run WebCrypto on secure origins.

## Threat model

It protects against **retention** (the secret is gone after one read or its
expiry), **the operator and database theft** for secrets encrypted in the
browser or CLI (the server never receives their key), **tampering** with stored
rows, **link previews and read receipts**, **cross-site requests**, and
**DOM-based XSS** (Trusted Types with no policies).

It does not protect against a malicious operator who changes the JavaScript
it serves (true of every web-delivered end-to-end tool; the CLI avoids it),
whoever holds a link with no passphrase, or a large flood kept up from many
networks.

- [Threat model and known limitations](docs/threat-model.md)
- [Security self-assessment](docs/security-assessment.md): each attack, its
  defence, and the test that proves it
- [Reporting a vulnerability](SECURITY.md)

## Design decisions

Each has a record in [`docs/adr/`](docs/adr/) with its context, cost and the
alternatives rejected.

| # | Decision |
| --- | --- |
| [0001](docs/adr/0001-two-step-reveal.md) | A `GET` never reads the secrets table; only a `POST` burns |
| [0002](docs/adr/0002-delete-decides-the-winner.md) | The `DELETE`, not a lock, decides who gets the secret |
| [0003](docs/adr/0003-key-in-the-fragment.md) | The key lives in the URL fragment; the passphrase is sent as a stand-in |
| [0004](docs/adr/0004-sqlite-for-everything.md) | SQLite for secrets and rate limits, no other service |
| [0005](docs/adr/0005-bind-the-row-into-the-ciphertext.md) | The row's columns are GCM associated data |
| [0006](docs/adr/0006-cap-scrypt-below-the-thread-pool.md) | scrypt never takes the last thread-pool thread, and its queue is bounded |
| [0007](docs/adr/0007-at-most-once.md) | Delivery is at most once, not exactly once |
| [0008](docs/adr/0008-reserve-storage-for-short-lived-secrets.md) | Long-lived secrets get only part of the storage ceiling |

## Project layout

```
server.js            entry point: config, timeouts, hourly sweep, graceful shutdown
src/app.js           routes, validation, error handling
src/db.js            SQLite schema, the burn, the storage ceiling and shares
src/crypto.js        server layer (AES-256-GCM, row binding, rotation) + passphrase layer
src/concurrency.js   the bounded FIFO semaphore that caps scrypt
src/security.js      CSP with a per-request nonce and Trusted Types, other headers
src/limits.js        rate limiters, stored in SQLite
src/client/          the pages, WebCrypto (e2e.js), #key handling (link-key.js)
cli/bar.js           command-line client, sharing e2e.js with the browser
test/ · browser/     node:test suite · Playwright suite
docs/                protocol, threat model, security assessment, deploy guide, ADRs
```

## Prior art

One-time secret links aren't new, and for real work, use a mature tool:
[Yopass](https://github.com/jhaals/yopass) and
[PrivateBin](https://github.com/PrivateBin/PrivateBin) also keep the key in the
fragment, [OneTimeSecret](https://github.com/onetimesecret/onetimesecret)
encrypts on the server, and
[Bitwarden Send](https://bitwarden.com/help/send-encryption/) is part of a
Bitwarden account. What this project adds is depth on a few points: a
passphrase that is both an encryption layer and attempt-limited without the
server seeing it, links that give away nothing until the burn, rows bound to
their metadata, and each of those guarantees written down and tested.

## Status

**Complete.** What's left is maintenance: dependency updates, security fixes
and reported issues. Deliberately left for later, each designed already:
more than one machine (Postgres and Redis behind the same interface,
[ADR 0004](docs/adr/0004-sqlite-for-everything.md#how-this-would-scale)),
verifiable page code through reproducible builds, and a retry key for dropped
connections ([ADR 0007](docs/adr/0007-at-most-once.md#alternatives)).

## License

[MIT](LICENSE)
