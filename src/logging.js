/**
 * Logging, built around what must *not* be recorded: a secret's URL is as good
 * as the secret, so tokens are replaced before anything is written, and request
 * bodies are never touched. Client IPs are left out too; a tool built so that
 * secrets stop existing should not keep a record of who opened which link.
 */

let format = 'text';

/**
 * `text` for a terminal, `json` (one object per line) for an aggregator. Set
 * once at startup; every line goes through logEvent(), so the stream never
 * mixes the two.
 */
/** @param {{ format?: string | null }} [options] */
export function configureLogging({ format: requested } = {}) {
  format = requested === 'json' ? 'json' : 'text';
  return format;
}

/**
 * @param {'info'|'warn'|'error'} level
 * @param {string} event      machine-readable name, e.g. "request"
 * @param {object} fields     structured detail; must never contain a token,
 *                            a passphrase, or anything from a request body
 * @param {string} [text]     human-readable rendering for the text format
 */
export function logEvent(level, event, fields = {}, text = undefined) {
  const write = level === 'error' ? console.error : level === 'warn' ? console.warn : console.log;

  if (format === 'json') {
    write(JSON.stringify({ ts: new Date().toISOString(), level, event, ...fields }));
    return;
  }

  write(
    text ??
      `[${event}] ${Object.entries(fields)
        .map(([key, value]) => `${key}=${value}`)
        .join(' ')}`
  );
}

// The shape of every token: a UUID, matched in either case.
const TOKEN_ANYWHERE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

/**
 * Anything under /s/, in any case (Express routes are case-insensitive), is
 * logged as /s/:token. A token anywhere else in a path is replaced too, so a
 * mangled link (a doubled slash, an extra prefix) is never written down either.
 */
/** @param {string} pathname */
function redactPath(pathname) {
  if (/^\/+s(\/|$)/i.test(pathname)) return '/s/:token';
  return pathname.replace(TOKEN_ANYWHERE, ':token');
}

export function requestLogger(req, res, next) {
  const startedAt = process.hrtime.bigint();

  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - startedAt) / 1e6;
    // originalUrl: a mounted handler strips its prefix from req.path. The
    // query string is dropped; nothing in this app puts data there.
    const path = redactPath(req.originalUrl.split('?')[0]);
    const status = res.statusCode;

    // 5xx is ours to fix, 4xx is worth noticing, everything else is routine.
    const level = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';

    logEvent(
      level,
      'request',
      { method: req.method, path, status, ms: Number(ms.toFixed(1)) },
      `[req] ${req.method} ${path} ${status} ${ms.toFixed(1)}ms`
    );
  });

  next();
}

export { redactPath };
