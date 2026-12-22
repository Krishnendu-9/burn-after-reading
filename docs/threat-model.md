# Threat model

What Burn After Reading protects against, what it doesn't, and the limits that
follow from its design. The attacks considered, each with the test that stops
it, are in the [security self-assessment](security-assessment.md). Each
decision referred to here has a record in [`adr/`](adr/).

## What it protects against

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
  ([ADR 0005](adr/0005-bind-the-row-into-the-ciphertext.md)).
- **Preview bots and cross-site requests.** Burning needs a same-origin `POST`.
- **Read receipts.** `GET` answers identically for every token. The one
  bounded exception is protected secrets: a wrong passphrase answers `401`
  while the secret exists, and the fifth one destroys it.
- **DOM-based XSS.** Trusted Types with no allowed policies: the pages
  can't assign a string to `innerHTML` or any other HTML sink.

## What it does not protect against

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
- **A large, sustained flood from many networks.** Rate limits bound each
  address (each /48 for IPv6 creates), and storage shares keep 1-hour secrets
  available and bound how long a flood lasts after it stops
  ([ADR 0008](adr/0008-reserve-storage-for-short-lived-secrets.md)). Enough
  networks, kept up, can still block new secrets while the flood lasts. Without
  accounts there is nothing else to count; a CDN or WAF in front is the remedy.
  Secrets already stored are never evicted.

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
  hide an interception ([ADR 0007](adr/0007-at-most-once.md)).
