/**
 * Keeps an end-to-end link's key out of the tab's session history, where Back
 * or a restored session would otherwise show it after the secret is gone.
 *
 * - The confirmation page moves the key from its URL into sessionStorage, under
 *   the link's path, as it loads.
 * - Every page that ends a reveal (the secret, or "destroyed") takes it from
 *   there, deletes it, and strips any fragment from its own URL.
 *
 * Why sessionStorage: until the reveal the key must survive a reload and a
 * crash restore, or the secret burns undecryptable. It belongs to the tab, not
 * to one history entry, so deleting it also covers a reader who went Back after
 * a wrong passphrase. Without storage the key stays in the URL; losing it would
 * be worse.
 *
 * Out of reach: the browser's global history records the original URL, key
 * included, before any script runs (see docs/threat-model.md, known limitations).
 *
 * No DOM access, so the unit tests run this exact file under Node; the
 * browser tests run it for real.
 */

// Normalised like the /s/<token> the form posts to, so a page reached at a
// variant spelling (/S/…, /s/…/) still files and finds the key under one name.
const storageKey = (location) =>
  `e2e-key:${location.pathname.toLowerCase().replace(/\/+$/, '')}`;

const fragmentOf = (location) => (location.hash.length > 1 ? location.hash.slice(1) : null);

const withoutFragment = (location) => `${location.pathname}${location.search}`;

function read(storage, location) {
  try {
    return storage.getItem(storageKey(location));
  } catch {
    return null;
  }
}

/**
 * For the confirmation page: on load, on hashchange (a link pasted into a tab
 * already showing this page), and on a back/forward cache restore.
 *
 * @param {{ hash: string, pathname: string, search: string }} location
 * @param {{ state: any, replaceState: (state: any, unused: string, url: string) => void }} history
 * @param {Storage | null} storage sessionStorage, or null where it is unavailable
 * @returns {{ key: string | null, inUrl: boolean }} `inUrl` means storage failed
 *   and the key is still in the address bar, so the form must carry it itself.
 */
export function takeKey(location, history, storage) {
  const fromUrl = fragmentOf(location);
  if (!fromUrl) return { key: read(storage, location), inUrl: false };
  if (!storage) return { key: fromUrl, inUrl: true };

  try {
    storage.setItem(storageKey(location), fromUrl);
  } catch {
    return { key: fromUrl, inUrl: true };
  }

  history.replaceState(history.state, '', withoutFragment(location));
  return { key: fromUrl, inUrl: false };
}

/**
 * For any page that ends a reveal. Returns the key, if there was one, and
 * leaves none behind in storage or in this page's URL.
 */
export function releaseKey(location, history, storage) {
  const key = fragmentOf(location) ?? read(storage, location);

  try {
    storage.removeItem(storageKey(location));
  } catch {
    // Nothing was stored, or storage is unavailable.
  }

  if (location.hash) history.replaceState(history.state, '', withoutFragment(location));
  return key;
}
