import crypto from 'node:crypto';

/**
 * Content-Security-Policy for this app.
 *
 * Everything the pages need is served from our own origin — fonts are bundled by
 * Vite rather than fetched from Google — so the only exceptions are `data:`
 * images (the SVG favicon and the CSS dropdown chevron) and a per-request
 * nonce for the one inline script that applies the saved theme before paint.
 */
function contentSecurityPolicy(nonce) {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    // Nothing here is ever framed, submits off-site, or loads plugins.
    "frame-ancestors 'none'",
    "form-action 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    // DOM XSS guard: the browser refuses any string handed to innerHTML, eval
    // and other script sinks. The pages only ever write textContent, so no
    // policy is needed, and 'none' means none can be created.
    "require-trusted-types-for 'script'",
    "trusted-types 'none'"
  ].join('; ');
}

/**
 * The headers every response carries. Mounted before the static handler, so
 * bundled assets are covered; that handler then swaps in a long Cache-Control
 * for their hashed filenames.
 *
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 */
export function securityHeaders(req, res, next) {
  const nonce = crypto.randomBytes(16).toString('base64');
  res.locals.nonce = nonce;

  // Secrets must never be retained by a browser, proxy, or CDN.
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.set('Content-Security-Policy', contentSecurityPolicy(nonce));
  // No Referer leaves for another site, so the token never travels in one.
  // Not `no-referrer`: that also makes browsers send `Origin: null` on this
  // site's own POSTs, which would defeat the Origin check in app.js.
  res.set('Referrer-Policy', 'same-origin');
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'DENY');
  res.set('Cross-Origin-Opener-Policy', 'same-origin');
  res.set('Cross-Origin-Resource-Policy', 'same-origin');
  // Its own process where the browser can: a compromised page elsewhere in
  // the same site can't share memory with this one.
  res.set('Origin-Agent-Cluster', '?1');
  // No speculative DNS lookups for anything a page mentions.
  res.set('X-DNS-Prefetch-Control', 'off');
  res.set('X-Permitted-Cross-Domain-Policies', 'none');
  // The pages use none of these. Clipboard writes need no permission.
  res.set(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), ' +
      'bluetooth=(), display-capture=(), browsing-topics=()'
  );

  // Only meaningful over TLS, and setting it in local development would pin
  // localhost to HTTPS in the developer's browser.
  if (req.secure) {
    res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  next();
}
