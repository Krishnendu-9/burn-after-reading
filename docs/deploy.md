# Deploying

The app is one container and one volume. What it needs from the host is
HTTPS, because browsers only run WebCrypto on secure origins. Over plain HTTP
the page can't encrypt, and says so.

Two routes, both using the files in [`deploy/`](../deploy/).

## A. A small VM with Caddy (recommended)

Any Linux VM with a public IP works: a free-tier cloud VM, or a ~$5 a month
VPS. Caddy obtains and renews the certificate itself.

1. Point a DNS `A` (and `AAAA`) record for your domain at the VM. Open ports
   80 and 443, TCP and UDP for 443.
2. Install Docker, then:

   ```bash
   git clone https://github.com/Krishnendu-9/burn-after-reading.git && cd burn-after-reading
   cp .env.example .env
   docker run --rm -v "$PWD:/app" -w /app node:22-slim node scripts/keygen.js   # prints SECRET_KEY=…
   ```

   In `.env`, set `SECRET_KEY` and `DOMAIN=secrets.example.com`.
3. Start it:

   ```bash
   docker compose -f docker-compose.yml -f deploy/compose.caddy.yml up -d --build
   ```

The override unpublishes the app's own port, so it's reachable only through
Caddy. It also sets `BASE_URL=https://$DOMAIN` and `TRUST_PROXY=1`. Caddy runs
read-only, with no capabilities beyond binding ports 80 and 443.

## B. Your own machine through a Cloudflare Tunnel

No public IP, no open ports, and free. It's only up while the machine is on.

1. In the Cloudflare dashboard (Zero Trust → Networks → Tunnels), create a
   tunnel. Add a public hostname pointing to `http://app:3000`, and copy the
   tunnel token.
2. In `.env`, set `SECRET_KEY`, `DOMAIN` and `TUNNEL_TOKEN`.
3. Start it:

   ```bash
   docker compose -f docker-compose.yml -f deploy/compose.tunnel.yml up -d --build
   ```

**The trust cost.** Cloudflare terminates TLS, so it serves the pages and
could, in principle, change the JavaScript that does the encryption. That's
the same position as the operator in the [threat model](threat-model.md), now held by a
second party. End-to-end ciphertext still passes through it unreadable, but a
modified page wouldn't be. For a demo that's fine; for real secrets, prefer A.

## As a public demo

If strangers will try it (a link on a CV, say), add these to `.env` before
starting:

```bash
DEMO_MODE=1          # a banner on every page; every secret expires within the hour
MAX_SECRETS=1000     # a smaller ceiling: a demo never needs ten thousand rows
REPO_URL=https://github.com/Krishnendu-9/burn-after-reading   # the banner's "run your own" link
```

Demo mode changes nothing about the encryption or the burn. It only makes
sure nobody mistakes the demo for a service to rely on, and that what they
leave behind is gone within the hour.

## After either

- `curl -fsS https://$DOMAIN/healthz` answers `{"status":"ok"}`.
- `curl -sI https://$DOMAIN/` shows `strict-transport-security` and the
  `content-security-policy` with `trusted-types`. HSTS appears only once the
  app sees HTTPS through the proxy, which is what `TRUST_PROXY=1` does.
- Create a secret in the browser, open the link in a private window, reveal it
  once, then reveal it again to see "self-destructed".
- `docker compose logs app` shows `/s/:token`, never a real token.

## Operating it

- **Updates:** `git pull && docker compose -f docker-compose.yml -f deploy/<override>.yml up -d --build`.
  Unread secrets survive in the volume.
- **Key rotation:** move the old key to `SECRET_KEY_PREVIOUS`, set a new
  `SECRET_KEY`, restart, and drop the old key after 7 days.
- **Backups:** you probably don't want any. A backup is a copy of ciphertext
  that outlives the burn. That's harmless for end-to-end secrets, but readable
  later with `SECRET_KEY` for plaintext-API ones (see the
  [known limitations](threat-model.md#known-limitations)). If you must keep
  them, keep the retention short and store them apart from the key.
- **Monitoring:** set `METRICS_TOKEN` and scrape `/metrics`. Keep that private,
  because the counters show when secrets are revealed.

## Without Compose

With plain `docker run`, pass `SECRET_KEY`, `BASE_URL` and `TRUST_PROXY=1`, and
**mount a volume at `/app/data`**, where SQLite lives. Without one, every unread
secret dies with the container. To keep the key out of the container's
environment (and so out of `docker inspect`), mount it as a file:

```bash
docker run -d -p 3000:3000 -v bar-data:/app/data \
  -v "$PWD/secret_key:/run/secrets/secret_key:ro" \
  -e SECRET_KEY_FILE=/run/secrets/secret_key \
  -e BASE_URL=https://secrets.example.com -e TRUST_PROXY=1 \
  burn-after-reading
```

## The image

Multi-stage, with a **distroless** runtime: Node and its libraries, but no
shell, no package manager and no npm. It runs as uid 1000, has a
`HEALTHCHECK`, and shuts down cleanly on `docker stop`. Base images are pinned
by digest. `docker-compose.yml` adds a read-only root filesystem, drops every
Linux capability and sets `no-new-privileges`. CI starts the image under the
same restrictions, scans it with Trivy (failing on fixable high or critical
CVEs) and keeps a CycloneDX SBOM of each build. On POSIX systems the database
files are made owner-only (`0600`) at startup.

## Configuration reference

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | 32 bytes as 64 hex chars; `npm run keygen` makes one. |
| `SECRET_KEY_PREVIOUS` | Optional old keys, comma-separated, decryption only, for rotation. |
| `SECRET_KEY_FILE` · `SECRET_KEY_PREVIOUS_FILE` · `METRICS_TOKEN_FILE` | Read the value from a file instead, as Docker and Kubernetes secrets provide. Setting both forms of one is refused. |
| `BASE_URL` | Public origin used to build links. Must be the real `https://` URL in production; the server warns at startup when it isn't. |
| `NODE_ENV` | `production` in production: caches the asset manifest and turns on the startup warnings. |
| `TRUST_PROXY` | **Off by default. Set it (`1` behind one proxy) only if a proxy really is in front**, or clients can forge `X-Forwarded-For` and bypass every rate limit. |
| `METRICS_TOKEN` | Turns on `/metrics` for this bearer token (32+ characters; `npm run keygen -- --metrics`). Keep it private, because the counters show *when* secrets are revealed. |
| `SCRYPT_CONCURRENCY` · `SCRYPT_QUEUE_LIMIT` | Passphrase derivations allowed at once, default `UV_THREADPOOL_SIZE − 1` (3), and allowed to wait, default `64`. Past that, requests get `503` with `Retry-After` and use nothing up. |
| `PORT` · `DATABASE_PATH` · `MAX_SECRETS` | Defaults: `3000`, `data/app.db`, `10000` stored rows. A row takes at most about 160 KB, so plan for up to `MAX_SECRETS` × 160 KB of disk (1.6 GB at the default). |
| `LOG_REQUESTS` · `LOG_FORMAT` | Per-request logs, with tokens redacted; `text` or `json`. |
| `REPO_URL` · `AUTHOR_NAME` | Optional GitHub links and footer credit. |
| `DEMO_MODE` | `1` for a public demo: a banner on every page, and every secret expires within the hour. See [above](#as-a-public-demo). |

### Limits

Rate limits are per IP address: 20 creates per 15 minutes and 100 per day,
60 reveals and 300 requests per 15 minutes. IPv6 addresses count by network:
a /48 for creates, a /56 for everything else. The daily cap stops a single
address from filling the storage ceiling. Many addresses together can fill only
the share for long-lived secrets: rows alive a day from now may hold a quarter
of it and rows alive an hour from now three quarters, so 1-hour secrets always
have room ([ADR 0008](adr/0008-reserve-storage-for-short-lived-secrets.md)).
The limits live in SQLite, so they survive restarts and are shared by every
process using the file. Requests must send their headers within 10 seconds and
finish within 30, JSON bodies are capped at 64 KB and form bodies at 128 KB.
