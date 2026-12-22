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
the same position as the operator in the README's threat model, now held by a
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

- `curl -fsS https://$DOMAIN/healthz` answers `{"status":"ok",…}`.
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
  later with `SECRET_KEY` for plaintext-API ones (see the README's known
  limitations). If you must keep them, keep the retention short and store them
  apart from the key.
- **Monitoring:** set `METRICS_TOKEN` and scrape `/metrics`. Keep that private,
  because the counters show when secrets are revealed.
