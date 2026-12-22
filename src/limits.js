import { rateLimit } from 'express-rate-limit';

import { SqliteRateLimitStore } from './rate-limit-store.js';
import { logEvent } from './logging.js';
import { metrics } from './metrics.js';

const FIFTEEN_MINUTES = 15 * 60 * 1000;
const ONE_DAY = 24 * 60 * 60 * 1000;

/**
 * Where express-rate-limit reports trouble, routed through logEvent so a
 * LOG_FORMAT=json stream stays JSON. Configuration warnings are logged by code
 * only: some of their messages quote the client's IP, which this app never logs.
 */
function report(level, error, context) {
  if (error?.code?.startsWith('ERR_ERL_')) {
    logEvent(
      level,
      'rate_limit_config',
      { code: error.code, help: error.help ?? null },
      `[rate-limit] ${error.code} — see ${error.help}`
    );
    return;
  }

  // Anything else is a store failure: SQLite's own message, no request data.
  const message = error instanceof Error ? error.message : String(error);
  logEvent(
    level,
    'rate_limit_error',
    { message, context: context ?? null },
    `[rate-limit] ${context ?? 'error'} — ${message}`
  );
}

// Exported for the tests: express-rate-limit runs these checks only on the
// first request a limiter sees, so they can't reliably be provoked over HTTP.
export const rateLimitLogger = {
  warn: (error, context) => report('warn', error, context),
  error: (error, context) => report('error', error, context)
};

/**
 * IPv6 addresses are counted by network, not one by one: a single host is
 * usually handed a whole /64, so per-address counting would give it billions
 * of budgets. Reads and page views use express-rate-limit's default, /56.
 */
const DEFAULT_IPV6_SUBNET = 56;

/**
 * Creates are what fill storage, so they are counted per /48, the largest
 * block routinely handed to one customer (free tunnel brokers included).
 * Counted per /56, one such block would be 256 separate budgets. A /48 shared
 * by many people, a university for one, shares a budget; the cost of that is
 * a 429, while the alternative is one person filling storage for everyone.
 */
const CREATE_IPV6_SUBNET = 48;

/** Counts live in SQLite, so they survive restarts and are shared by processes. */
function limiter({ name, limit, message, windowMs = FIFTEEN_MINUTES, ipv6Subnet = DEFAULT_IPV6_SUBNET }) {
  return rateLimit({
    windowMs,
    limit,
    ipv6Subnet,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    store: new SqliteRateLimitStore(name),
    logger: rateLimitLogger,
    handler(req, res) {
      metrics.rateLimited({ limiter: name });
      // By path, the same rule as the error handler: the JSON API answers in
      // JSON whichever limiter fired.
      if (req.originalUrl.startsWith('/api/')) {
        return res.status(429).json({ error: message });
      }
      res.status(429).render('too-many', { message });
    }
  });
}

/** Every create writes a row that stays until it is read or expires. */
export const createLimiter = limiter({
  name: 'create',
  limit: 20,
  ipv6Subnet: CREATE_IPV6_SUBNET,
  message: 'Too many secrets created from this address. Try again in a few minutes.'
});

/**
 * The 15-minute limit alone lets one address store 20 × 4 × 24 × 7 = 13,440
 * week-long secrets, more than the whole storage ceiling, so a single client
 * could lock everyone else out. A day's budget of 100 caps one address at 700
 * live rows. Counted against the address, never stored with the secret. What
 * many addresses together can do is bounded by the storage shares in db.js.
 */
export const createDailyLimiter = limiter({
  name: 'create-daily',
  limit: 100,
  windowMs: ONE_DAY,
  ipv6Subnet: CREATE_IPV6_SUBNET,
  message: 'Too many secrets created from this address today. Try again tomorrow.'
});

/** Tokens carry 122 random bits, so this is about load, not guessing. */
export const revealLimiter = limiter({
  name: 'reveal',
  limit: 60,
  message: 'Too many attempts from this address. Try again in a few minutes.'
});

/** Catch-all backstop for everything else. */
export const globalLimiter = limiter({
  name: 'global',
  limit: 300,
  message: 'Too many requests from this address. Try again in a few minutes.'
});
