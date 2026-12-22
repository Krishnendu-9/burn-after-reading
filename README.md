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
| 🙈 | **No read receipts, safe from link previews.** `GET` never touches the database, so live, burned and invented links look identical; only a `POST` burns. | [`app.js`](src/app.js) · [ADR 0001](docs/adr/0001-two-step-reveal.md) | [`burn.test.js`](test/burn.test.js) |
| 🔑 | **The server never sees the key or the passphrase.** The key stays in `#fragment`; the passphrase becomes a PBKDF2 stand-in salted with the key, while the server still enforces 5 attempts. | [`e2e.js`](src/client/e2e.js) · [ADR 0003](docs/adr/0003-key-in-the-fragment.md) | Request bodies checked in Chromium, Firefox and WebKit: [`reveal.spec.js`](browser/reveal.spec.js) |
| 🧷 | **Tamper-evident rows.** Token, expiry and flags are GCM associated data, so a moved payload, an extended expiry or a flipped flag fails to decrypt. Old payloads still read; a new one can't be downgraded. | [`crypto.js`](src/crypto.js) · [ADR 0005](docs/adr/0005-bind-the-row-into-the-ciphertext.md) | [`crypto.test.js`](test/crypto.test.js) |
| 📏 | **A measured bottleneck, fixed.** A burst of passphrase guesses filled libuv's 4-thread pool and stalled static files (p50 100–230 ms). Capping scrypt one below the pool brought that to 3–18 ms on Windows and Linux. | [`concurrency.js`](src/concurrency.js) · [ADR 0006](docs/adr/0006-cap-scrypt-below-the-thread-pool.md) | `npm run bench` · [`concurrency.test.js`](test/concurrency.test.js) |
| 📜 | **A real protocol.** A written spec with test vectors, checked against both WebCrypto and an independent `node:crypto` implementation, and a CLI that interoperates with the web page. | [`docs/protocol.md`](docs/protocol.md) · [`cli/bar.js`](cli/bar.js) | [`protocol.test.js`](test/protocol.test.js) · [`cli.test.js`](test/cli.test.js) |

Plus a strict CSP with **Trusted Types** (`'none'`, so no HTML sink accepts a
string), tokens redacted from every log line, and rate limits persisted in
SQLite. CI type-checks, gates both coverage and **mutation score**, runs three
browsers plus WCAG checks, and runs CodeQL and OpenSSF Scorecard. It also scans
a distroless, read-only Docker image with Trivy and keeps an SBOM of every
build. The attacks considered and the tests that stop them are in the
[security self-assessment](docs/security-assessment.md).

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

better-sqlite3 ships its compiled binary inside the package. npm 11 uses it as
is. npm 10 (bundled with Node 22) compiles it from source anyway, which needs
Python and a C++ toolchain. If you're on npm 10 without those, use
`npm install --ignore-scripts`; no dependency needs an install script.

For production: `npm run build`, set `NODE_ENV=production`, then `npm start`.

### From the command line

```bash
echo "db password: hunter2" | node cli/bar.js send --server http://localhost:3000 --ttl 1h
# http://localhost:3000/s/1c6e…#Qm9v…

node cli/bar.js read 'http://localhost:3000/s/1c6e…#Qm9v…'
# db password: hunter2
```

`--passphrase` prompts without echoing, or reads `BAR_PASSPHRASE` from the
environment in scripts. A passphrase is never accepted as an argument, where
other users could read it in the process list. Run `npm link` once to get
`bar` on your `PATH`.

## Testing

| Command | What it runs |
| --- | --- |
| `npm test` | Unit and integration suite on Node's built-in runner: HTTP routes, crypto, races, CLI, protocol vectors |
| `npm run test:browser` | Playwright in Chromium, Firefox and WebKit, against the real server, plus axe-core WCAG 2.1 AA checks of every page in light and dark mode ([`browser/`](browser/)) |
| `npm run test:coverage` | The suite under c8, failing below 90% lines, 80% branches and 85% functions (currently ~95% of lines) |
| `npm run test:mutation` | Stryker: mutates the code under `src/` and checks that a test fails each time. Fails below a 70% score (about 85% on 19 December 2026, with `crypto.js` at 95% and `concurrency.js` at 100%; mutants that hang count as caught, so the figure moves a few points between runs); the report is in `reports/mutation/` |
| `npm run typecheck` | `tsc` over the JavaScript and its JSDoc, in strict mode |
| `npm run lint` | ESLint, including a rule that keeps `console` out of `src/` (logs go through the redactor) |
| `npm run bench` | Static-asset latency during a burst of passphrase checks, with and without the scrypt cap |
| `npm run loadtest` | Requests per second and latency for each kind of request, one process, 32 connections ([below](#performance)) |

The first time you run the browser tests, install the browsers with
`npx playwright install chromium firefox webkit`.

### Performance

One process on a laptop (Intel i5-12450H, Windows 11, Node 26), with the load
generator on the same machine. The ranges cover two runs, 32 connections each.
CI runs the same test on Linux and posts the table on each run's summary page.

| Request | Per second | p50 | p99 |
| --- | --- | --- | --- |
| Confirmation page (`GET /s/<token>`) | 870–1,010 | 27–35 ms | 73 ms |
| Create (`POST /api/secrets`) | 1,060–1,260 | 22–29 ms | 45–63 ms |
| Reveal, after its own create | 750–925 pairs | 15–18 ms | 47–87 ms |
| Passphrase reveal, after its own create | 24–25 pairs | 630–680 ms | 750–770 ms |

Everything but passphrase secrets runs at about a thousand requests a second.
Passphrase secrets are deliberately slow: scrypt takes about 100 ms, and at
most three run at once ([ADR 0006](docs/adr/0006-cap-scrypt-below-the-thread-pool.md)),
so the queue sets their latency. That cap is also what keeps everything else
responsive during a burst of guesses. Beyond one machine, see
[ADR 0004](docs/adr/0004-sqlite-for-everything.md#how-this-would-scale).

## API

The full wire format, status codes and test vectors are in
[`docs/protocol.md`](docs/protocol.md).

| Request | What happens |
| --- | --- |
| `POST /api/secrets` | Takes `ciphertext` (encrypted by the client) or plain `message`, plus an optional `ttlHours` (1, 24 or 168) and `passphrase`. Returns `{ token, url, … }`. |
| `POST /api/secrets/:token/reveal` | The burn, answered in JSON, for API clients and the CLI. |
| `GET /s/:token` | The confirmation page. Never reads the database. Other spellings redirect to `/s/<token>`. |
| `POST /s/:token` | The burn, from the confirmation form. |
| `GET /healthz` | `200` while the database answers, `503` when it doesn't. |
| `GET /metrics` | Prometheus counters, only when `METRICS_TOKEN` is set, and only with that bearer token. |

Both `POST` routes refuse requests that a browser marks as coming from another
site (`Sec-Fetch-Site`), or, from browsers too old to send that, whose `Origin`
is another site or `null`. Clients that send neither header, like `curl` and
the CLI, are unaffected. `Referrer-Policy` is `same-origin` rather than
`no-referrer` for this reason: under `no-referrer`, browsers send `Origin: null`
from the site's own pages too, which the browser tests confirm in all three
engines.

## Project layout

```
server.js                entry point: config, hourly sweep, graceful shutdown
src/app.js               routes, validation, error handling
src/db.js                SQLite schema, the burn, the storage ceiling
src/crypto.js            server layer (AES-256-GCM, row binding, rotation) + passphrase layer
src/concurrency.js       the FIFO semaphore that caps scrypt
src/security.js          CSP with a per-request nonce and Trusted Types, other headers
src/limits.js            rate limiters (15-minute and daily), stored by rate-limit-store.js
src/metrics.js           Prometheus counters, with no tokens or addresses in any label
src/logging.js, env.js   redacted text/JSON logs; env readers (blank = unset, *_FILE)
src/client/              main.js (the pages), e2e.js (WebCrypto), link-key.js (#key handling)
cli/bar.js               command-line client, sharing e2e.js with the browser
views/                   EJS pages
test/                    node:test suite        browser/   Playwright suite
docs/                    protocol.md + vectors, adr/ (design decisions), deploy.md, security-assessment.md
deploy/                  Caddy and Cloudflare Tunnel compose overrides
scripts/                 keygen.js, bench.js, loadtest.js
```

## Configuration

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | 32 bytes as 64 hex chars; `npm run keygen` makes one. |
| `SECRET_KEY_PREVIOUS` | Optional old keys, comma-separated, decryption only, for rotation. |
| `SECRET_KEY_FILE` · `SECRET_KEY_PREVIOUS_FILE` · `METRICS_TOKEN_FILE` | Read the value from a file instead, as Docker and Kubernetes secrets provide. Setting both forms of one is refused. |
| `BASE_URL` | Public origin used to build links. Must be the real `https://` URL in production; the server warns at startup when it isn't. |
| `NODE_ENV` | `production` in production: caches the asset manifest and turns on the startup warnings. |
| `TRUST_PROXY` | **Off by default. Set it (`1` behind one proxy) only if a proxy really is in front**, or clients can forge `X-Forwarded-For` and bypass every rate limit. |
| `METRICS_TOKEN` | Turns on `/metrics` for this bearer token (32+ characters; `npm run keygen -- --metrics`). Keep it private, because the counters show *when* secrets are revealed. |
| `SCRYPT_CONCURRENCY` | Passphrase derivations allowed at once. Defaults to `UV_THREADPOOL_SIZE − 1` (3). |
| `PORT` · `DATABASE_PATH` · `MAX_SECRETS` | Defaults: `3000`, `data/app.db`, `10000` stored rows. |
| `LOG_REQUESTS` · `LOG_FORMAT` | Per-request logs, with tokens redacted; `text` or `json`. |
| `REPO_URL` · `AUTHOR_NAME` | Optional GitHub links and footer credit. |
| `DEMO_MODE` | `1` for a public demo: a banner on every page, and every secret expires within the hour. See [`docs/deploy.md`](docs/deploy.md#as-a-public-demo). |

Rate limits are per IP address: 20 creates per 15 minutes and 100 per day,
60 reveals and 300 requests per 15 minutes. The daily cap stops a single
address from filling the 10,000-row ceiling for everyone. The limits live in
SQLite, so they survive restarts and are shared by every process using the file.

## Docker

```bash
docker compose up -d --build   # reads your .env
docker compose down            # the volume, and your secrets, survive
```

With plain `docker run`, pass `SECRET_KEY`, `BASE_URL` and `TRUST_PROXY=1`, and
**mount a volume at `/app/data`**, where SQLite lives. Without one, every unread
secret dies with the container. Serve it over HTTPS, because browsers only
encrypt in the page on secure origins. [`docs/deploy.md`](docs/deploy.md) has
two ready setups: Caddy with automatic certificates, or a Cloudflare Tunnel.

The image is multi-stage, with a **distroless** runtime: Node and its
libraries, but no shell, no package manager and no npm. It runs as uid 1000,
has a `HEALTHCHECK`, and shuts down cleanly on `docker stop`. Base images are
pinned by digest. `docker-compose.yml` adds a read-only root filesystem, drops
every Linux capability and sets `no-new-privileges`. CI starts the image under
the same restrictions, scans it with Trivy (failing on fixable high or
critical CVEs) and keeps a CycloneDX SBOM of each build.

To keep the key out of the container's environment (and so out of
`docker inspect`), mount it as a file:

```bash
docker run -d -p 3000:3000 -v bar-data:/app/data \
  -v "$PWD/secret_key:/run/secrets/secret_key:ro" \
  -e SECRET_KEY_FILE=/run/secrets/secret_key \
  -e BASE_URL=https://secrets.example.com -e TRUST_PROXY=1 \
  burn-after-reading
```

On POSIX systems the database files are made owner-only (`0600`) at startup.

## Threat model

**What it protects against**

- **Retention.** The secret stops existing after one read, or after its TTL,
  instead of sitting in a chat log indefinitely.
- **The operator, for secrets made in the browser or the CLI.** The server
  stores ciphertext whose key it never receives. Even with `SECRET_KEY` and a
  copy of the database, it can't read them.
- **Database theft.** Rows are AES-256-GCM ciphertext. A stolen `app.db` is
  useless without `SECRET_KEY`, and for end-to-end secrets it's useless even
  with it.
- **Silent interception.** Reads are destructive, so if someone gets there
  first, the recipient sees "already destroyed".
- **Tampering by someone who can write to the database.** A moved payload, an
  extended expiry or a flipped flag fails to decrypt
  ([ADR 0005](docs/adr/0005-bind-the-row-into-the-ciphertext.md)).
- **Preview bots and cross-site requests.** Burning needs a same-origin `POST`.
- **Read receipts.** `GET` answers identically for every token. The one
  bounded exception is protected secrets: a wrong passphrase answers `401`
  while the secret exists, and the fifth one destroys it.
- **DOM-based XSS.** Trusted Types with no allowed policies: the pages
  can't assign a string to `innerHTML` or any other HTML sink.

**What it does not protect against**

- **A malicious operator who changes the code.** The browser runs the
  JavaScript the server sends, and a modified `main.js` could capture keys.
  That limit applies to every web-delivered end-to-end tool. The CLI doesn't
  have it; self-hosting narrows it.
- **The operator, for plaintext submissions.** Secrets sent as `message` are
  encrypted by the server, which could read them unless a passphrase was set.
  For these, the passphrase itself reaches the server in the reveal request.
- **Whoever holds the link**, if no passphrase is set. The URL, key included,
  is a bearer token.
- **Destruction by someone with the link but not the passphrase.** Five wrong
  attempts destroy a protected secret. That's deliberate: interception ends in
  visible destruction rather than disclosure.
- **Your transport, and a malicious recipient.** This shortens the window; it
  doesn't secure the channel or what the reader does next.
- **Server-side logs outside the app.** Your proxy may log paths, which
  include the token. The token is worthless after the burn, and the `#key` never
  reaches any log.

## Known limitations

These follow from the design or the platform beneath it. Deployment can narrow
some of them; no code change removes them.

- **Plaintext in JavaScript strings.** The parsed body, the decrypted result
  and the rendered page are immutable strings, which can't be zeroed. They stay
  in the heap until garbage collection, and until then can turn up in a core
  dump, a heap snapshot or swap. Disabling those narrows this.
- **A burn is a delete, not an erasure.** `secure_delete` zeroes a burned row
  at the next checkpoint, and the hourly sweep truncates the write-ahead log.
  Below SQLite, filesystem journals, SSD wear-levelling, snapshots and backups
  can still hold the bytes. What survives is ciphertext.
- **No forward secrecy for server-encrypted secrets.** Anyone with an old copy
  of the database who later obtains `SECRET_KEY` can read every plaintext-API
  secret in that copy that had no passphrase.
- **The attempt limit holds only online.** With the database and
  `SECRET_KEY`, the passphrase layer can be attacked offline at scrypt's cost
  per guess. For end-to-end secrets, the guesses need the link's key too.
- **`attempts` is not authenticated.** Someone who can write to the database
  can reset it and keep guessing online. Binding it is pointless, because the
  starting value of zero is always valid.
- **A link outlives its secret.** Chat history, clipboard managers and the
  browser's global history (which records the URL, key included, before any
  script runs) keep copies. Those copies are harmless only if the server's
  ciphertext is really gone.
- **"Someone got there first" only covers people using the app.** Anyone with
  read access to the database can copy a payload without burning it.
- **Nothing proves who created a secret.** Identify the sender by the channel
  the link arrived on.
- **A secret can be lost unread.** The burn commits before the response is
  sent, so a crash or a dropped connection in between loses the secret, and
  the reader sees it as destroyed. The alternative, delivering it twice, would
  hide an interception ([ADR 0007](docs/adr/0007-at-most-once.md)).

## Reporting a vulnerability

Privately, please; see [`SECURITY.md`](SECURITY.md).

## Design decisions

The reasoning behind the main choices, and what each one costs, is in
[`docs/adr/`](docs/adr/): two-step reveal, single-winner burn, key in the
fragment, SQLite only, row binding, the scrypt cap, and at-most-once delivery.

## Prior art

One-time secret links are not a new idea, and the key-in-the-fragment design
is shared with mature tools. If you need one for real work, use one of these:

- [**Yopass**](https://github.com/jhaals/yopass) encrypts in the browser with
  OpenPGP, keeps the key in the fragment, and deletes one-time secrets on
  first retrieval.
- [**PrivateBin**](https://github.com/PrivateBin/PrivateBin) is an
  end-to-end encrypted pastebin (AES-256-GCM in the browser, key in the
  fragment). It has a burn-after-reading option, and since 1.7 it has a
  confirmation step that protects against link previews.
- [**OneTimeSecret**](https://github.com/onetimesecret/onetimesecret) encrypts
  on the server, so the server sees each secret before encrypting it. A secret
  can also require a passphrase to view.
- [**Bitwarden Send**](https://bitwarden.com/help/send-encryption/) keeps the
  key in the fragment, with an access count, an expiry and an optional
  password that gates access but plays no part in the encryption. It's part of
  a Bitwarden account.

What this project adds is depth on a few points, rather than a new product:

- **The passphrase is an encryption layer and attempt-limited, and for
  secrets made in the browser or the CLI the server never sees it.** The
  client sends a stand-in derived from the passphrase and the link's key, so
  the server can't test guesses without the link. It still enforces five
  attempts ([ADR 0003](docs/adr/0003-key-in-the-fragment.md)).
- **Opening a link never reads the database.** Live, burned and invented links
  get the same page, so polling a link can't serve as a read receipt
  ([ADR 0001](docs/adr/0001-two-step-reveal.md)).
- **Stored rows are bound to their metadata.** Moving a payload, extending an
  expiry or flipping a flag in the database makes it unreadable
  ([ADR 0005](docs/adr/0005-bind-the-row-into-the-ciphertext.md)).
- **Each guarantee is written down and tested:** a race test across threads,
  browser tests in three engines, protocol test vectors checked against two
  implementations, mutation testing, and a decision record for each trade-off.

## Status and roadmap

**Complete.** The scope above is built, tested and documented. From here, the
work is maintenance: dependency updates (Dependabot), security fixes, and
answering reported issues.

Deliberately left for later, each with its design already written down:

- **More than one machine.** Storage behind an interface, with a Postgres
  version (`DELETE … RETURNING` after the unseal) and rate limits in Redis.
  The same race test would run against both
  ([ADR 0004](docs/adr/0004-sqlite-for-everything.md#how-this-would-scale)).
- **Verifiable page code.** Reproducible builds with the bundle's hashes
  published in a signed release, and a `bar verify` command that checks what a
  server actually serves. This narrows the "malicious operator" limitation
  above. It can't remove it.
- **A retry key for dropped connections**, if secrets are ever seen being lost
  in delivery ([ADR 0007](docs/adr/0007-at-most-once.md#alternatives)).

## License

[MIT](LICENSE)
