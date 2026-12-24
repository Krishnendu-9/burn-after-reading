# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's **Security → Report a
vulnerability** on this repository
(<https://github.com/Krishnendu-9/burn-after-reading/security/advisories/new>).
Don't open a public issue or pull request for one.

Include what you found, how to reproduce it, and what an attacker gains. A
proof of concept against a local instance (`npm run dev`) is ideal. **Never
test against an instance someone else runs.**

This is a personal project maintained in spare time. Expect an acknowledgement
within a week. A fix and an advisory follow as soon as the issue is
understood, with credit to you unless you'd rather not be named.

## Scope

In scope: the server (`server.js`, `src/`), the pages it serves (`views/`,
`src/client/`), the CLI (`cli/`), the Docker image, and the protocol in
[`docs/protocol.md`](docs/protocol.md).

Out of scope, because they are documented trade-offs rather than bugs (see
the [threat model](docs/threat-model.md) and its known limitations):

- A malicious operator modifying the code they serve.
- Whoever holds a link without a passphrase reading the secret.
- Someone with the link but not the passphrase destroying a protected secret
  with five wrong attempts.
- Copies of a link kept by browser history, clipboards or chat apps.
- Volumetric denial of service. Rate limits bound each address, and storage
  shares keep 1-hour secrets available, but a large flood kept up from many
  networks can still block new secrets while it lasts.

## Supported versions

Only `main` is supported. There are no releases or long-lived branches.

## How the project is checked

[`docs/security-assessment.md`](docs/security-assessment.md) lists the attacks
considered, the defence for each and the test that proves it. CI runs CodeQL,
`npm audit`, a Trivy scan of the Docker image, OpenSSF Scorecard and
Dependabot on top of the test suites.
