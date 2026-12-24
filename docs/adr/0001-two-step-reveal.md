# 0001. A `GET` never reads the secrets table; only a `POST` burns

Accepted · 2026-08-11

## Context

These links get pasted into chat, and chat apps and mail scanners fetch every
URL to build a preview. If opening the link burned the secret, a preview bot
would destroy it before the recipient ever clicked.

A confirmation page fixes that, but if it looked the token up (to show "this
secret has expired", say), then a live link and a dead link would answer
differently. Anyone holding the link could then check, silently and as often as
they liked, whether the recipient had read it yet.

## Decision

`GET /s/<token>` renders the same confirmation page for every well-formed
token, without reading the secrets table. The burn is a same-origin `POST` from
that page's form. The `POST` is the only request whose answer depends on
whether the secret exists.

## Consequences

- Link previews are harmless, and probing a link reveals nothing.
- The page can't say when a secret expires, or that it has already been read,
  until someone commits to the burn.
- A passphrase-protected secret is the one bounded exception: a wrong
  passphrase answers `401` while the secret exists. Five wrong attempts destroy
  it (see [0003](0003-key-in-the-fragment.md)).
- `POST` handlers refuse requests whose `Sec-Fetch-Site` is not
  `same-origin`, so another site can't burn secrets on its visitors' behalf.

## Alternatives

- **Burn on `GET`.** Simplest, but preview bots destroy secrets.
- **Burn on `GET`, but skip known bot user agents.** An endless, leaky list.
- **Look up on `GET` to show the status.** Hands every link-holder a free read
  receipt.
