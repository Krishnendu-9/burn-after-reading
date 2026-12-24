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
const TOKEN_SHAPE = new RegExp(TOKEN_ANYWHERE.source, 'i');

// eslint-disable-next-line no-control-regex -- matching control characters is the point
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/g;

/**
 * Request data loses its control characters before it reaches a log line, so it
 * cannot start a fake entry or send escape codes to a terminal. Node's HTTP
 * parser already refuses them in a request line, but not when it runs with
 * --insecure-http-parser, and the log should not depend on that. The newline
 * replace is the form CodeQL's log-injection query recognises; the second
 * covers the rest.
 * @param {string} value
 */
function printable(value) {
  return String(value).replace(/\n|\r/g, '').replace(CONTROL_CHARACTERS, '');
}

/** @param {string} segment */
function decodeSegment(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/**
 * Anything under /s/, in any case (Express routes are case-insensitive), is
 * logged as /s/:token. A token anywhere else in a path is replaced too, so a
 * mangled link (a doubled slash, an extra prefix) is never written down either.
 * Express decodes route parameters, so /api/secrets/<token>/reveal also works
 * with the token percent-encoded: a segment that decodes to one is replaced whole.
 */
/** @param {string} pathname */
function redactPath(pathname) {
  if (/^\/+s(\/|$)/i.test(pathname)) return '/s/:token';
  return printable(
    pathname
      .split('/')
      .map((segment) =>
        TOKEN_SHAPE.test(segment) || !TOKEN_SHAPE.test(decodeSegment(segment))
          ? segment.replace(TOKEN_ANYWHERE, ':token')
          : ':token'
      )
      .join('/')
  );
}

export function requestLogger(req, res, next) {
  const startedAt = process.hrtime.bigint();

  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - startedAt) / 1e6;
    // originalUrl: a mounted handler strips its prefix from req.path. The
    // query string is dropped; nothing in this app puts data there.
    const path = redactPath(req.originalUrl.split('?')[0]);
    const method = printable(req.method);
    const status = res.statusCode;

    // 5xx is ours to fix, 4xx is worth noticing, everything else is routine.
    const level = status >= 500 ? 'error' : status >= 400 ? 'warn' : 'info';

    logEvent(
      level,
      'request',
      { method, path, status, ms: Number(ms.toFixed(1)) },
      `[req] ${method} ${path} ${status} ${ms.toFixed(1)}ms`
    );
  });

  next();
}

export { redactPath, printable };
