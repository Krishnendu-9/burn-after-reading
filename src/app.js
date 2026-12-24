import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';

import {
  createSecret,
  burnSecret,
  countAll,
  expiryAfterHours,
  pingDatabase,
  storageRefusal,
  NotAttemptedError,
  UnreadableSecretError
} from './db.js';
import { QueueFullError } from './concurrency.js';
import {
  checkKeys,
  encrypt,
  decrypt,
  encryptWithPassphrase,
  openPassphraseLayer,
  scryptLoad
} from './crypto.js';
import { assets } from './assets.js';
import { createLimiter, createDailyLimiter, revealLimiter, globalLimiter } from './limits.js';
import { securityHeaders } from './security.js';
import { requestLogger, logEvent, redactPath, printable } from './logging.js';
import { metrics, gauge, renderMetrics } from './metrics.js';
import { envNumber } from './env.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..');

const MAX_SECRET_LENGTH = 10_000;
const TTL_CHOICES = [1, 24, 168]; // hours: 1 hour, 1 day, 1 week
const DEFAULT_TTL_HOURS = 24;
const DEMO_TTL_HOURS = 1;

const MIN_PASSPHRASE_LENGTH = 4;
const MAX_PASSPHRASE_LENGTH = 200;
const MIN_METRICS_TOKEN_LENGTH = 32;

/**
 * Bounds for browser ciphertext, base64url(iv ‖ ciphertext ‖ tag). The server
 * can't measure the plaintext, so the ceiling is derived from
 * MAX_SECRET_LENGTH: at most 3 UTF-8 bytes per UTF-16 code unit, plus IV and
 * tag, then base64's 4/3.
 */
const E2E_OVERHEAD_BYTES = 12 + 16;
const MAX_CIPHERTEXT_LENGTH = Math.ceil(
  ((MAX_SECRET_LENGTH * 3 + E2E_OVERHEAD_BYTES) * 4) / 3
);
const MIN_CIPHERTEXT_LENGTH = Math.ceil(((E2E_OVERHEAD_BYTES + 1) * 4) / 3);
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** Tokens come from crypto.randomUUID(). Anything else is turned away unread. */
const TOKEN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Hard ceiling on stored rows. Rate limits cap one address; this caps a crowd,
 * so the disk never fills and takes the whole app down with it.
 */
const MAX_STORED_SECRETS = envNumber('MAX_SECRETS', 10_000);

const wantsJson = (req) => req.originalUrl.startsWith('/api/');

/**
 * Shown when a secret was burned but its page could not be rendered. The
 * secret is gone either way: a burn is never undone (ADR 0007).
 */
const OPENED_BUT_NOT_SHOWN =
  'This secret was opened and deleted, but the page that should have shown it ' +
  'failed. It cannot be shown again: ask the sender for a new link.';

/** SQLite's "YYYY-MM-DD HH:MM:SS" is UTC with no zone; say so. */
const isoUtc = (sqliteTime) => `${sqliteTime.replace(' ', 'T')}Z`;

/** Seconds a client turned away for load should wait before trying again. */
const BUSY_RETRY_SECONDS = 2;
const STORAGE_RETRY_SECONDS = 60;

/**
 * Bodies are capped at what the largest valid request needs, so nobody can
 * make the server buffer more. JSON: a 10,000-character message written
 * entirely as \uXXXX escapes is 60 KB, and the largest ciphertext ~40 KB.
 * Form posts: the same message percent-encoded is at most 90 KB.
 */
const JSON_BODY_LIMIT = '64kb';
const FORM_BODY_LIMIT = '128kb';

/**
 * Aborts when the client goes away before its response is sent, so a
 * request still waiting for a scrypt thread gives up its place in the queue.
 *
 * @param {import('express').Response} res
 */
function abortWhenClientLeaves(res) {
  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableFinished) controller.abort();
  });
  return controller.signal;
}

/**
 * Whether `error` means the passphrase derivation never ran: the queue was
 * full, or this request's own signal aborted while it waited.
 *
 * @param {unknown} error
 * @param {AbortSignal} signal
 */
const derivationNeverRan = (error, signal) =>
  error instanceof QueueFullError || (signal.aborted && error === signal.reason);

const STORAGE_REFUSALS = {
  full: 'Storage is full right now. Please try again shortly.',
  'long-lived-full':
    'Storage for secrets that last this long is full right now. Choose a shorter ' +
    'expiry, or try again later.'
};

/**
 * Whether a request was sent by another site's page, acting on its visitor's
 * behalf.
 *
 * Current browsers send Sec-Fetch-Site on every request, and anything but
 * same-origin is refused. Browsers too old for it (Safari before 16.4, for
 * one) still send Origin on a POST, so that is checked instead. It works
 * because Referrer-Policy is `same-origin`: under `no-referrer` a browser
 * sends `Origin: null` even from this site's own pages, and another site can
 * send `null` too, so the two could not be told apart. `null` is refused.
 *
 * Clients that send neither header (curl, the CLI) are not browsers acting
 * for someone else, so they are let through.
 *
 * @param {import('express').Request} req
 * @param {string | null} ownOrigin the origin of BASE_URL
 */
function isCrossSite(req, ownOrigin) {
  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite) return fetchSite !== 'same-origin';

  const origin = req.get('origin');
  if (origin === undefined) return false;
  if (origin === ownOrigin) return false;
  // The address the request actually came in on, which differs from BASE_URL
  // when the site is reached by another name (localhost, a LAN address).
  return origin !== `${req.protocol}://${req.get('host')}`;
}

/**
 * CSRF guard for the routes that change state; see isCrossSite().
 *
 * A refused reveal gets its own page, not "destroyed": the secret was not
 * touched, and that page would tell main.js to discard the link's key.
 *
 * @param {string} baseUrl
 * @returns {import('express').RequestHandler}
 */
function sameOriginGuard(baseUrl) {
  /** @type {string | null} */
  let ownOrigin = null;
  try {
    ownOrigin = new URL(baseUrl).origin;
  } catch {
    // Not a URL: only the request's own address counts as this site.
  }

  return (req, res, next) => {
    if (!isCrossSite(req, ownOrigin)) return next();
    refuseCrossSite(req, res);
  };
}

/**
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 */
function refuseCrossSite(req, res) {
  if (wantsJson(req)) {
    return res.status(403).json({ error: 'Requests from other sites are not accepted.' });
  }

  const raw = req.params.token;
  const token = typeof raw === 'string' ? raw.toLowerCase() : undefined;
  res.status(403).render('refused', {
    heading: 'That request was turned away',
    message:
      'A secret can only be revealed from this site’s own page, so a request ' +
      'from anywhere else is refused. Nothing was changed: the secret is still ' +
      'there. Open the link again and reveal it from the page it shows.',
    back: token && TOKEN.test(token) ? { href: `/s/${token}`, label: 'Back to the secret' } : null
  });
}

/**
 * The burn, shared by the reveal page and the JSON API. See burnSecret() in
 * db.js for how exactly one caller wins.
 *
 * @param {string} token a valid, lowercase token
 * @param {string} passphrase trimmed; '' when none was sent
 * @param {AbortSignal} signal aborts the wait for a scrypt thread
 */
async function openSecret(token, passphrase, signal) {
  const result = await burnSecret(token, async (row) => {
    // The server layer on its own first: failing here is never the reader's
    // doing (a key changed without rotation, or the row was altered), so it
    // must not cost a passphrase attempt.
    let inner;
    try {
      inner = decrypt(row.payload, {
        token,
        expiresAt: row.expires_at,
        requiresPassphrase: row.requires_passphrase === 1,
        clientEncrypted: row.client_encrypted === 1
      });
    } catch (error) {
      throw new UnreadableSecretError(error);
    }

    if (!row.requires_passphrase) return inner;
    if (!passphrase) throw new Error('passphrase required');
    // Creation refuses anything longer, so it is wrong; no scrypt spent on it.
    if (passphrase.length > MAX_PASSPHRASE_LENGTH) throw new Error('passphrase too long');
    try {
      return await openPassphraseLayer(inner, passphrase, signal);
    } catch (error) {
      // Turned away before scrypt ran: nothing was tested, so it costs no
      // attempt. Only the queue's own refusals qualify; a wrong passphrase
      // always counts, even if the client has gone by the time it's known.
      if (derivationNeverRan(error, signal)) throw new NotAttemptedError(error);
      throw error;
    }
  });

  switch (result.status) {
    case 'ok':
      metrics.revealed();
      break;
    case 'locked':
      metrics.wrongPassphrase();
      break;
    case 'exhausted':
      metrics.wrongPassphrase();
      metrics.destroyed({ reason: 'attempts' });
      break;
    case 'busy':
      metrics.busy({ route: 'reveal' });
      break;
    case 'unreadable':
      metrics.unreadable();
      // An operator problem, so it is logged loudly, but without the token.
      logEvent(
        'error',
        'secret_unreadable',
        {
          hint:
            'SECRET_KEY changed? Put the old key in SECRET_KEY_PREVIOUS. ' +
            'Otherwise the row was altered.'
        },
        '[error] a secret could not be decrypted with any configured key — ' +
          'SECRET_KEY changed? Put the old key in SECRET_KEY_PREVIOUS. ' +
          'Otherwise the row was altered.'
      );
      break;
  }

  return result;
}

const readPassphrase = (body) =>
  typeof body?.passphrase === 'string' ? body.passphrase.trim() : '';

/**
 * Builds the Express app. Kept apart from server.js so tests can mount it on
 * an ephemeral port without the background sweep.
 *
 * @param {object} options
 * @param {string} options.baseUrl   Origin used to build shareable links.
 * @param {string|null} [options.repoUrl]
 * @param {string|null} [options.authorName] Credited in the footer when set.
 * @param {boolean|number|string} [options.trustProxy]
 *   Proxy hops to trust for `req.ip` and `req.secure`. Must stay off unless a
 *   proxy really is in front, or clients can forge X-Forwarded-For and dodge
 *   every rate limit.
 * @param {boolean} [options.logRequests] One line per request, tokens redacted.
 * @param {string|null} [options.metricsToken] Serves /metrics to this bearer token.
 * @param {boolean} [options.demoMode] A public demo: every page says not to use
 *   it for real secrets, and every secret expires within the hour.
 */
export function createApp({
  baseUrl,
  repoUrl = null,
  authorName = null,
  trustProxy = false,
  logRequests = true,
  metricsToken = null,
  demoMode = false
}) {
  // Fail at startup, with a fixable message, rather than on the first request.
  checkKeys();
  assets();
  if (metricsToken !== null && metricsToken.length < MIN_METRICS_TOKEN_LENGTH) {
    throw new Error(
      `METRICS_TOKEN must be at least ${MIN_METRICS_TOKEN_LENGTH} characters. ` +
        'Generate one with: npm run keygen -- --metrics'
    );
  }

  const app = express();

  app.set('view engine', 'ejs');
  app.set('views', path.join(ROOT, 'views'));
  app.set('trust proxy', trustProxy);
  app.disable('x-powered-by');

  if (logRequests) app.use(requestLogger);

  app.use(securityHeaders);

  app.use(express.json({ limit: JSON_BODY_LIMIT }));
  app.use(express.urlencoded({ extended: false, limit: FORM_BODY_LIMIT }));
  app.use(
    '/dist',
    express.static(path.join(ROOT, 'public', 'dist'), {
      // securityHeaders already set no-store, and serve-static never replaces
      // a header, so `maxAge` alone was ignored. Filenames carry a content
      // hash, so a year is safe.
      setHeaders(res) {
        res.set('Cache-Control', 'public, max-age=31536000, immutable');
      }
    })
  );

  app.locals.assets = assets;
  app.locals.repoUrl = repoUrl;
  app.locals.authorName = authorName;
  // Shared with the templates so the form's limits can't drift from the API's.
  app.locals.passphraseLength = { min: MIN_PASSPHRASE_LENGTH, max: MAX_PASSPHRASE_LENGTH };
  app.locals.demoMode = demoMode;

  // A demo keeps nothing for long: one hour, whatever a client asks for. The
  // response's expiresInHours says what was granted.
  const ttlChoices = demoMode ? [DEMO_TTL_HOURS] : TTL_CHOICES;
  const defaultTtlHours = demoMode ? DEMO_TTL_HOURS : DEFAULT_TTL_HOURS;

  // Above the rate limiter: platforms poll this every few seconds, and would
  // otherwise get the app marked unhealthy by its own limiter.
  app.get('/healthz', (req, res) => {
    try {
      pingDatabase();
      // Nothing more: uptime would tell anyone when the process last restarted.
      res.json({ status: 'ok' });
    } catch {
      res.status(503).json({ status: 'error' });
    }
  });

  if (metricsToken !== null) mountMetrics(app, metricsToken);

  app.use(globalLimiter);

  const sameOriginOnly = sameOriginGuard(baseUrl);

  /* ---------------------------------------------------------------- routes */

  app.get('/', (req, res) => {
    res.render('index', {
      maxLength: MAX_SECRET_LENGTH,
      ttlChoices,
      defaultTtlHours
    });
  });

  // Create. `ciphertext` is what the web form and the CLI send: encrypted
  // under a key that lives only in the link's #fragment. `message` is
  // plaintext, for simple API clients and browsers without WebCrypto; the
  // server encrypts that one itself, and so could read it.
  app.post(
    '/api/secrets',
    sameOriginOnly,
    createLimiter,
    createDailyLimiter,
    async (req, res) => {
      const body = req.body ?? {};
      const ciphertext = typeof body.ciphertext === 'string' ? body.ciphertext : null;
      const message = typeof body.message === 'string' ? body.message : '';
      const passphrase = readPassphrase(body);
      const ttlHours = ttlChoices.includes(Number(body.ttlHours))
        ? Number(body.ttlHours)
        : defaultTtlHours;
      const tooLong = `Message is too long (max ${MAX_SECRET_LENGTH.toLocaleString()} characters).`;

      if (ciphertext !== null) {
        if (ciphertext.length > MAX_CIPHERTEXT_LENGTH) {
          return res.status(413).json({ error: tooLong });
        }
        if (ciphertext.length < MIN_CIPHERTEXT_LENGTH || !BASE64URL.test(ciphertext)) {
          return res.status(400).json({ error: 'The encrypted message is malformed.' });
        }
      } else {
        if (!message.trim()) {
          return res.status(400).json({ error: 'A message is required.' });
        }
        if (message.length > MAX_SECRET_LENGTH) {
          return res.status(413).json({ error: tooLong });
        }
      }
      if (passphrase && passphrase.length < MIN_PASSPHRASE_LENGTH) {
        return res.status(400).json({
          error: `A passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`
        });
      }
      if (passphrase.length > MAX_PASSPHRASE_LENGTH) {
        return res.status(400).json({ error: 'That passphrase is too long.' });
      }

      const clientEncrypted = ciphertext !== null;
      const content = clientEncrypted ? ciphertext : message;

      // Every column the reveal relies on is bound into the payload, so it only
      // decrypts in this row, with this expiry and these flags.
      const binding = {
        token: crypto.randomUUID(),
        expiresAt: expiryAfterHours(ttlHours),
        requiresPassphrase: Boolean(passphrase),
        clientEncrypted
      };
      const { token } = binding;
      const limits = { maxRows: MAX_STORED_SECRETS };

      /** @param {'full' | 'long-lived-full'} reason */
      const refuseStorage = (reason) => {
        metrics.storageFull({ reason });
        return res
          .status(503)
          .set('Retry-After', String(STORAGE_RETRY_SECONDS))
          .json({ error: STORAGE_REFUSALS[reason] });
      };

      // Before the ~100 ms of scrypt a passphrase costs, so a full store
      // doesn't keep the thread pool busy turning people away.
      const early = storageRefusal(binding.expiresAt, limits);
      if (early) return refuseStorage(early);

      let payload;
      if (passphrase) {
        const signal = abortWhenClientLeaves(res);
        try {
          payload = await encryptWithPassphrase(content, passphrase, binding, signal);
        } catch (error) {
          if (!derivationNeverRan(error, signal)) throw error;
          if (signal.aborted) return; // Nobody is waiting for an answer.
          metrics.busy({ route: 'create' });
          return res
            .status(503)
            .set('Retry-After', String(BUSY_RETRY_SECONDS))
            .json({ error: 'The server is busy. Nothing was stored: try again in a moment.' });
        }
      } else {
        payload = encrypt(content, binding);
      }

      // Checked again inside the insert's transaction, so requests arriving
      // together cannot all take the last free slot.
      const stored = createSecret({ ...binding, payload }, limits);
      if (stored !== 'stored') return refuseStorage(stored);

      metrics.created({ end_to_end: String(clientEncrypted), protected: String(Boolean(passphrase)) });

      // No key in the URL: for an end-to-end secret the client appends "#<key>".
      res.status(201).json({
        token,
        url: `${baseUrl}/s/${token}`,
        expiresInHours: ttlHours,
        protected: Boolean(passphrase),
        endToEnd: clientEncrypted
      });
    }
  );

  // Reveal, for API clients such as the CLI. The same burn as the form below,
  // answered in JSON. See docs/protocol.md.
  app.post('/api/secrets/:token/reveal', sameOriginOnly, revealLimiter, async (req, res) => {
    const token = String(req.params.token).toLowerCase();
    if (!TOKEN.test(token)) {
      return res.status(404).json({ status: 'gone', error: 'This secret does not exist.' });
    }

    const result = await openSecret(token, readPassphrase(req.body), abortWhenClientLeaves(res));

    switch (result.status) {
      case 'ok':
        return res.json({
          status: 'ok',
          endToEnd: result.clientEncrypted,
          ...(result.clientEncrypted
            ? { ciphertext: result.message }
            : { message: result.message }),
          createdAt: isoUtc(result.createdAt)
        });
      case 'locked':
        return res.status(401).json({
          status: 'locked',
          error: 'The passphrase is missing or wrong.',
          attemptsLeft: result.attemptsLeft
        });
      case 'exhausted':
        return res.status(404).json({
          status: 'exhausted',
          error: 'Too many incorrect passphrases were entered, so this secret was destroyed.'
        });
      case 'unreadable':
        return res.status(500).json({
          status: 'unreadable',
          error: 'The server can no longer decrypt this secret. It has not been used up.'
        });
      case 'busy':
        return res
          .status(503)
          .set('Retry-After', String(BUSY_RETRY_SECONDS))
          .json({
            status: 'busy',
            error: 'The server is busy. Nothing was used up: try again in a moment.'
          });
      default:
        return res.status(404).json({
          status: 'gone',
          error: 'This secret was already read, expired, or never existed.'
        });
    }
  });

  // Step 1 of the reveal in a browser. Burning on GET let link previews
  // (Slack, Teams, mail scanners) destroy secrets before the recipient
  // clicked. It never reads the secrets table either: a live link must look
  // exactly like a dead one, or anyone holding it could poll it to learn
  // whether it had been read.
  app.get('/s/:token', revealLimiter, (req, res) => {
    const token = String(req.params.token).toLowerCase();
    if (!TOKEN.test(token)) {
      return res.status(404).render('destroyed');
    }

    // One address per secret: the page files the #key under its own path, and
    // the reveal looks it up under /s/<token>. Browsers keep the fragment
    // across a redirect.
    if (req.path !== `/s/${token}`) {
      return res.redirect(301, `/s/${token}`);
    }

    res.render('reveal', { token, error: null });
  });

  // Step 2: the burn. Preview bots never POST, so a person chose this.
  app.post('/s/:token', sameOriginOnly, revealLimiter, async (req, res) => {
    const token = String(req.params.token).toLowerCase();
    if (!TOKEN.test(token)) {
      return res.status(404).render('destroyed', { reason: null });
    }

    const passphrase = readPassphrase(req.body);
    const result = await openSecret(token, passphrase, abortWhenClientLeaves(res));

    switch (result.status) {
      case 'ok':
        // For an end-to-end secret `message` is still ciphertext; the page
        // decrypts it with the key from the #fragment.
        //
        // The row is already gone. Should the page fail to render, the error
        // handler's "it may still be there" would be false, so this failure
        // gets its own answer. Delivery is at most once (ADR 0007).
        return res.render(
          'secret',
          {
            message: result.message,
            createdAt: result.createdAt,
            clientEncrypted: result.clientEncrypted
          },
          (error, html) => {
            if (!error) return res.send(html);
            logEvent(
              'error',
              'secret_render_failed',
              { message: error.message, stack: error.stack ?? null },
              `[error] a burned secret's page failed to render — ${error.message}\n${error.stack ?? ''}`
            );
            res.status(500).render('destroyed', { reason: OPENED_BUT_NOT_SHOWN });
          }
        );
      case 'locked': {
        const left = result.attemptsLeft;
        return res.status(401).render('reveal', {
          token,
          error: passphrase
            ? `That passphrase was not correct. ${left} attempt${left === 1 ? '' : 's'} left before this secret is destroyed.`
            : 'This secret is passphrase-protected. Enter the passphrase the sender gave you.'
        });
      }
      case 'exhausted':
        return res.status(404).render('destroyed', {
          reason: 'Too many incorrect passphrases were entered, so this secret was destroyed.'
        });
      case 'unreadable':
        // `refused`, not `destroyed`: the row is kept, so main.js must keep the
        // link's key for when the server key is restored.
        return res.status(500).render('refused', {
          heading: 'This secret can’t be opened',
          message:
            'The server can no longer decrypt it, most likely because its encryption ' +
            'key was changed. It hasn’t been used up — if the key is restored, the ' +
            'same link will work. Otherwise, ask the sender for a new link.',
          back: null
        });
      case 'busy':
        // `refused`, so main.js keeps the link's key for the retry.
        return res
          .status(503)
          .set('Retry-After', String(BUSY_RETRY_SECONDS))
          .render('refused', {
            heading: 'The server is busy',
            message:
              'Too many passphrases are being checked right now, so yours was not checked ' +
              'yet. Nothing was used up: the secret is still there, and no attempt was ' +
              'counted. Go back and try again in a moment.',
            back: { href: `/s/${token}`, label: 'Back to the secret' }
          });
      default:
        return res.status(404).render('destroyed', { reason: null });
    }
  });

  // A link that picked up something after its token: trailing text pasted
  // with it, or a mangled share. The fallback below would call it destroyed
  // while the secret is untouched, so the reader would ask for a new link for
  // nothing. A GET goes to the link's real address, fragment and all; anything
  // else is turned away without being treated as a reveal.
  app.all('/s/:token/*rest', revealLimiter, (req, res) => {
    const token = String(req.params.token).toLowerCase();
    if (!TOKEN.test(token)) return res.status(404).render('destroyed');

    if (req.method === 'GET' || req.method === 'HEAD') {
      return res.redirect(301, `/s/${token}`);
    }
    res.status(404).render('refused', {
      heading: 'That address is not quite right',
      message:
        'There is something extra after the link’s token, so nothing was revealed and ' +
        'nothing was changed. Open the secret’s own address to reveal it.',
      back: { href: `/s/${token}`, label: 'Go to the secret' }
    });
  });

  /* ----------------------------------------------------- errors & fallback */

  app.use((req, res) => {
    if (wantsJson(req)) return res.status(404).json({ error: 'Not found.' });
    res.status(404).render('destroyed');
  });

  // `refused`, not `destroyed`: a request that failed here may well have left
  // its secret in place, and "destroyed" would tell main.js to drop the key.
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);

    const status = Number(err.status ?? err.statusCode) || 500;
    // A reveal's path carries its token, which is as good as the secret.
    const logPath = redactPath(req.path);
    const logMethod = printable(req.method);

    if (status < 500) {
      // Malformed or oversized bodies. body-parser attaches the raw body to the
      // error and V8's JSON messages quote the input, which here is the
      // plaintext, so only the error's type is logged.
      logEvent(
        'warn',
        'client_error',
        { method: logMethod, path: logPath, status, type: err.type ?? null },
        `[client-error] ${logMethod} ${logPath} — ${err.type ?? status}`
      );

      if (wantsJson(req)) {
        return res.status(status).json({ error: 'Could not read the request.' });
      }
      return res.status(status).render('refused', {
        heading: 'That request couldn’t be read',
        message:
          'Nothing was changed, so if you were revealing a secret, it is still there. ' +
          'Go back and try again.',
        back: null
      });
    }

    // Our own faults. Message and stack come from our code and SQLite, never
    // the request body; logged field by field so nothing else rides along.
    logEvent(
      'error',
      'server_error',
      { method: logMethod, path: logPath, message: err.message, stack: err.stack ?? null },
      `[error] ${logMethod} ${logPath} — ${err.message}\n${err.stack ?? ''}`
    );

    if (wantsJson(req)) {
      return res.status(500).json({ error: 'Something went wrong.' });
    }
    res.status(500).render('refused', {
      heading: 'Something went wrong',
      message:
        'The server ran into an error. If you were revealing a secret, it may still ' +
        'be there: go back and try again in a moment.',
      back: null
    });
  });

  return app;
}

/**
 * GET /metrics for a scraper holding the token. Above the rate limiter so
 * scrapes don't spend real visitors' budget; a token of 32+ characters can't
 * be guessed through it anyway. Digests are compared, so the comparison takes
 * the same time whatever the length of the guess.
 */
function mountMetrics(app, metricsToken) {
  const digest = (text) => crypto.createHash('sha256').update(text).digest();
  const expected = digest(`Bearer ${metricsToken}`);

  gauge('bar_secrets_stored', 'Rows in the secrets table, expired ones included.', countAll);
  gauge('bar_scrypt_running', 'Passphrase derivations running now.', () => scryptLoad().running);
  gauge('bar_scrypt_waiting', 'Passphrase derivations queued for a thread.', () => scryptLoad().waiting);

  app.get('/metrics', (req, res) => {
    if (!crypto.timingSafeEqual(digest(req.get('authorization') ?? ''), expected)) {
      return res.status(401).set('WWW-Authenticate', 'Bearer').json({ error: 'Unauthorized.' });
    }
    res.type('text/plain; version=0.0.4; charset=utf-8').send(renderMetrics());
  });
}
