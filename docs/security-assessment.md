# Security self-assessment

The attacks considered against this project, what stops each one, and the test
that shows it. Test names are given exactly, so `node --test --test-name-pattern
"<name>"` runs any one of them. Residual risks point to the
[known limitations](threat-model.md#known-limitations).

Last reviewed 2026-12-22.

## Getting at a secret

| Attack | Defence | Evidence |
| --- | --- | --- |
| **Read the database** (stolen backup, leaked volume) | Every row is AES-256-GCM under `SECRET_KEY`. End-to-end secrets are additionally encrypted under a key the server never receives. | `burn.test.js`: *the server key alone yields only the browser ciphertext* |
| **Read the database and steal `SECRET_KEY`** | End-to-end secrets still need the link's `#key`. Passphrase secrets need scrypt guesses (residual: the attempt limit only holds online). | `burn.test.js`: *the server alone cannot read a passphrase-protected secret* |
| **Move a payload into a row whose link you hold** | The token is GCM associated data. | `burn.test.js`: *a payload copied into another row does not decrypt there* |
| **Extend an unread secret's life, or flip its flags** | Expiry and flags are GCM associated data too ([ADR 0005](adr/0005-bind-the-row-into-the-ciphertext.md)). | `burn.test.js`: *pushing a secret’s expiry out, or flipping its flags, makes it unreadable* · `crypto.test.js`: *changing any bound column makes the payload unreadable* |
| **Downgrade a v2 payload to the old token-only format** | Only `v2:` payloads are read; one with its prefix dropped is refused as malformed. | `crypto.test.js`: *a v2 payload with its prefix dropped is refused* |
| **Guess a token** | UUID v4, 122 random bits; reveals are rate limited. | `burn.test.js`: *something that is not a token gets the destroyed page without a lookup* |
| **Guess a passphrase online** | Five wrong attempts, then the secret is destroyed. Attempts are counted in an immediate transaction, so parallel guesses can't share one count. Guesses already being checked when the fifth is counted still finish, so at most 4 + `SCRYPT_CONCURRENCY` (7 by default) can be tried, and none is delivered once the row is gone ([ADR 0002](adr/0002-delete-decides-the-winner.md)). | `burn.test.js`: *five wrong attempts destroy the secret* · *simultaneous wrong passphrases are each counted* |
| **Race the recipient for the same link** | The `DELETE`, not the `SELECT`, picks exactly one winner ([ADR 0002](adr/0002-delete-decides-the-winner.md)). | `race.test.js`: *8 threads racing the same link: exactly one wins* · `burn.test.js`: *ten simultaneous reveals of the same link: exactly one gets the secret* |
| **Learn the passphrase from the server** | End-to-end clients send a PBKDF2 stand-in salted with the link's key. A page that has the key but no WebCrypto to derive the stand-in (a plain-HTTP address) refuses to submit at all, rather than sending the passphrase as typed. | `burn.test.js`: *the stand-in helpers.js sends opens the passphrase layer; the passphrase itself does not* · `reveal.spec.js`: *the passphrase never reaches the server…* · *a browser that cannot use the link’s key is not allowed to reveal…* (real browsers, request bodies inspected) |

## Learning about a secret without reading it

| Attack | Defence | Evidence |
| --- | --- | --- |
| **Poll the link for a read receipt** | `GET` never reads the secrets table and answers identically for every token ([ADR 0001](adr/0001-two-step-reveal.md)). | `burn.test.js`: *GET gives away nothing about whether a secret is still live* |
| **Check whether a protected secret is unread** | A bounded, documented exception: four wrong attempts answer `401`, and the fifth destroys the secret. | `burn.test.js`: *five wrong attempts destroy the secret* |
| **Watch the metrics for the moment of reveal** | `/metrics` exists only with `METRICS_TOKEN`, and the token comparison runs in constant time over SHA-256 digests. | `api.test.js`: */metrics answers only to the configured bearer token* · *without METRICS_TOKEN there is no /metrics…* |
| **Find tokens in the logs** | Paths under `/s/` and any UUID elsewhere in a path are redacted; request bodies are never logged. | `infra.test.js`: *every spelling of a secret URL is redacted…* · `burn.test.js`: *an error on a reveal never writes the token to the logs* · *a malformed body is never written to the logs* |
| **Leak the token through `Referer` or a cache** | `Referrer-Policy: same-origin` (no `Referer` ever leaves for another site) and `Cache-Control: no-store` on every page. | `burn.test.js`: *secret pages are marked no-store and carry a CSP* |
| **Leave the key in browser history** | The page moves `#key` from the URL into `sessionStorage` and deletes it after the reveal (residual: the global history records the first URL). | `reveal.spec.js`: *only ciphertext leaves the sender’s page…* (Back finds no key, in three engines) · `link-key.test.js` |

## Acting through someone's browser

| Attack | Defence | Evidence |
| --- | --- | --- |
| **CSRF: another site burns a secret or creates them** | `POST` routes refuse any `Sec-Fetch-Site` other than `same-origin`. There are no cookies, so there's no session to ride. | `burn.test.js`: *a cross-site POST cannot burn a secret, and is not told it did* · *another site cannot create secrets through its visitors* · `api.test.js`: *a cross-site JSON reveal is refused…* |
| **The same, from a browser too old for `Sec-Fetch-Site`** | Without it, an `Origin` other than this site's, or `null`, is refused. `Referrer-Policy` is `same-origin` so that this site's own POSTs carry their real `Origin`; under `no-referrer` they send `null`, like a hostile page can. | `burn.test.js`: *a browser too old for Sec-Fetch-Site is judged by its Origin header* · *an old browser on another site cannot create secrets either…* · `reveal.spec.js`: *this site’s own POSTs carry its real Origin…* (three engines) |
| **DNS rebinding against an instance on someone's own machine** | A rebinding page counts as same-origin, so the check above doesn't stop it. It gains nothing: revealing needs a token, tokens are 122 random bits, and nothing lists or confirms them (`GET` never reads the secrets table). Creates it could make are rate limited and expire. Host-header allowlisting was left out because it breaks LAN and health-check access for no gain here. | `burn.test.js`: *GET gives away nothing about whether a secret is still live* · *something that is not a token gets the destroyed page without a lookup* |
| **Link previews burn the secret** | Burning needs a `POST`, which preview bots don't send. | `burn.test.js`: *GET does not burn the secret, however many times it is fetched* |
| **XSS through a secret's contents** | EJS escapes all output; the client only writes `textContent`; CSP allows no inline script except one per-request nonce; Trusted Types with no allowed policies. | `reveal.spec.js`: *Trusted Types are enforced…* and a CSP-violation watch on every page · `burn.test.js`: CSP assertions |
| **Clickjacking the reveal button** | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. | `burn.test.js`: *secret pages are marked no-store and carry a CSP* |
| **Open redirect** | The only redirects target `/s/<token>`, built from a token that passed validation. | `burn.test.js`: *other spellings of a link are redirected to the one the reveal uses* · *a link with something after its token goes to the secret, not to "destroyed"* |
| **Plaintext sent over plain HTTP** | Without WebCrypto, the form says so and requires an explicit tick before sending. | `burn.test.js`: *the compose form carries the plain-HTTP warning, hidden until needed* · *the compose form can never submit the plaintext as a GET* |

## Abuse and availability

| Attack | Defence | Evidence |
| --- | --- | --- |
| **Leave real secrets on a public demo** | `DEMO_MODE` puts a warning on every page and caps every secret at one hour, whatever a client asks for. | `demo.test.js`: *every kind of page says it is a public demo* · *a longer expiry asked for through the API is capped at one hour…* |
| **Fill the disk** | A 10,000-row ceiling, checked in the insert's own transaction; 20 creates per 15 minutes and 100 per day per address. | `burn.test.js`: *requests arriving together cannot overshoot the storage ceiling* · `api.test.js`: *one address cannot exceed its daily budget of creates* |
| **Lock everyone out by filling storage from many addresses** | Rows alive a day from now may hold a quarter of the ceiling, rows alive an hour from now three quarters, so 1-hour secrets always have room unless a flood is kept up, and recover within the hour when it stops ([ADR 0008](adr/0008-reserve-storage-for-short-lived-secrets.md)). Residual: a large, sustained botnet can still block creates while it lasts. | `burn.test.js`: *a flood of week-long secrets cannot lock out shorter ones* · `infra.test.js`: *rows alive a day from now may hold only a quarter of the ceiling* · *rows alive an hour from now may hold three quarters…* |
| **Multiply the create budget with IPv6 addresses** | Creates are counted per /48, so one allocation is one budget; reads stay per /56. | `api.test.js`: *creates are counted per IPv6 /48, so one allocation cannot multiply its budget* · *reveals are still counted per /56…* |
| **Stall the server with passphrase guesses** | scrypt runs off the event loop and is capped one below the thread-pool size, so I/O always has a thread. At most 64 derivations may wait; beyond that a request gets `503` with `Retry-After` and costs no attempt, and a client that disconnects while waiting leaves the queue ([ADR 0006](adr/0006-cap-scrypt-below-the-thread-pool.md)). A full store answers before any scrypt work. | `concurrency.test.js` · `busy.test.js`: *a reveal beyond the queue is turned away without costing an attempt* · *a client that gives up while queued frees its place…* · `burn.test.js`: *a full store answers before any passphrase is derived…* · `npm run bench` |
| **Make scrypt chew a huge passphrase** | Anything longer than the creation limit counts as a wrong guess before any scrypt work. | `burn.test.js`: *a passphrase longer than any that can be set counts as a wrong guess* |
| **Huge or malformed bodies** | Body limits sized to the largest valid request (64 KB of JSON, 128 KB of form data); malformed JSON answers `400`, and nothing is logged from it. | `burn.test.js`: *the body limits fit the largest valid request and nothing much bigger* · *malformed JSON is a 400, not a 500* |
| **Hold connections open with slow requests (slowloris)** | Headers must arrive within 10 seconds and the whole request within 30, checked every 2; Node's defaults allow a minute for headers and five for the request. | `server.test.js`: *a client that never finishes its headers is cut off* |
| **Dodge rate limits with `X-Forwarded-For`** | Proxy trust is off unless `TRUST_PROXY` is set, with a startup warning in production. | `infra.test.js`: *trust proxy accepts counts, booleans and named values* |
| **Reset the limits by forcing a restart** | Counts are stored in SQLite and shared by every process. | `infra.test.js`: *counts survive a new store instance, the way they survive a restart* |

## Code and supply chain

| Risk | Defence |
| --- | --- |
| **SQL injection** | Prepared statements throughout. The only interpolated SQL is the migration's column names, which come from a constant. CodeQL scans every push. |
| **Prototype pollution through bodies** | `express.urlencoded({ extended: false })` produces flat objects; JSON bodies are read field by field. |
| **A compromised dependency or action** | A lockfile with `npm ci`; actions pinned to commit SHAs; Dependabot with a 7-day cooldown; `npm audit` in CI (runtime fails at moderate); an SBOM for every image build; OpenSSF Scorecard. |
| **A vulnerable base image** | Trivy scans the built image in CI and fails on fixable high or critical CVEs. The runtime is distroless, with no shell or package manager. |
| **Container escape or tampering** | Runs as a non-root user with a read-only root filesystem, all capabilities dropped and `no-new-privileges` (see `docker-compose.yml`). |
| **Weak tests giving false confidence** | Mutation testing (`npm run test:mutation`) checks that the tests fail when the code changes, not just that they run it. |

## Not defended, by design

See the [threat model](threat-model.md) and its known limitations: a malicious operator
shipping modified JavaScript, a bearer link without a passphrase, plaintext in
JavaScript strings until garbage collection, no forward secrecy for
server-encrypted secrets, `attempts` unauthenticated against database writers,
copies of the link outside the app, and a secret lost when delivery fails after
the burn ([ADR 0007](adr/0007-at-most-once.md); the page that fails to render
then says the secret is gone: `burn.test.js`, *a secret whose page fails to
render is reported as opened, never as still there*).
