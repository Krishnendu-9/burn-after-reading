# Architecture decision records

The decisions that shape this project, why they were made, and what they cost.
Each record is short and states its trade-off. The dates for decisions made
before these records existed come from git history.

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-two-step-reveal.md) | A `GET` never reads the secrets table; only a `POST` burns | Accepted |
| [0002](0002-delete-decides-the-winner.md) | The `DELETE`, not a lock, decides who gets the secret | Accepted |
| [0003](0003-key-in-the-fragment.md) | The key lives in the URL fragment; the passphrase is sent as a stand-in | Accepted |
| [0004](0004-sqlite-for-everything.md) | SQLite for secrets and rate limits, no other service | Accepted |
| [0005](0005-bind-the-row-into-the-ciphertext.md) | The row's columns are GCM associated data | Accepted |
| [0006](0006-cap-scrypt-below-the-thread-pool.md) | scrypt never takes the last thread-pool thread | Accepted |
| [0007](0007-at-most-once.md) | Delivery is at most once, not exactly once | Accepted |
| [0008](0008-reserve-storage-for-short-lived-secrets.md) | Long-lived secrets get only part of the storage ceiling | Accepted |

New records use the same headings: Context, Decision, Consequences,
Alternatives.
