# 0007. Delivery is at most once, not exactly once

Accepted · 2026-12-19

## Context

[0002](0002-delete-decides-the-winner.md) makes sure only one request can win
the burn. It does not make sure the winner receives the secret. The `DELETE`
commits before the response is written, and several things can fail after that
point:

- the process crashes or is killed before the response leaves;
- the connection drops, a proxy times out, or the reader closes the tab;
- the page that shows the secret fails to render;
- for an end-to-end secret, the browser gets the ciphertext but no longer has
  the `#key` to open it.

In each case the row is gone and nobody saw the secret. Over a network, the
server cannot tell whether a response arrived without an acknowledgement, and
that acknowledgement can be lost too (the Two Generals problem). So "exactly
once" can't be promised. The choice is which way to fail: lose the secret
sometimes (at most once), or sometimes deliver it twice (at least once).

## Decision

At most once. The burn commits before delivery and is never undone. If delivery
fails, the secret is lost and the reader sees that it is gone. The sender makes
a new link.

A page that fails to render after the burn says so: the secret was opened and
deleted. Before this decision it fell through to the generic error page, which
says "it may still be there" and keeps the link's key. That was false.

## Consequences

- A secret can be lost without anyone reading it, in the short window between
  the `DELETE` committing and the response arriving. That loss is visible: the
  next try shows "destroyed", and the sender is asked for a new link.
- A secret is never readable twice. That is the property the threat model
  depends on: if someone else got there first, the recipient finds out
  ([threat model, "Silent interception"](../threat-model.md#what-it-protects-against)).
- The README promises a link that "can be read only once" and "at most one
  reader", not exactly once.
- `burn.test.js`: *a secret whose page fails to render is reported as opened,
  never as still there*.

## Alternatives

- **Acknowledge, then delete.** The reveal only claims the row for a short
  lease, and the reader's acknowledgement deletes it. If the acknowledgement is
  lost, the lease expires and the secret can be read again. That is at least
  once. Worse, an interceptor who reads the secret and never acknowledges
  leaves it readable for the recipient, who never learns it was read. That
  destroys the property above.
- **A retry key chosen by the client.** The reader sends a random retry key
  with the reveal. The server keeps the delivered payload for about a minute,
  under a hash of that key, so the same client can ask again after a dropped
  connection. This is the idempotency-key pattern payment APIs use. It would
  close most of the window, but it keeps the payload on the server after the
  burn, and for secrets sent as plaintext that payload is readable by the
  server. The window it closes is milliseconds long, and losing a secret there
  costs one new link, so it isn't worth it. It is the change to make if losses
  are ever observed in practice.
