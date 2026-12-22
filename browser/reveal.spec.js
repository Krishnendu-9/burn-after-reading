// The browser half of the guarantees, in Chromium, Firefox and WebKit: what
// leaves the page, where the link's key goes, and what Back finds. The unit
// tests in test/ cover the same logic against simulated location and history
// objects; these run it for real.
import { test, expect } from '@playwright/test';

/**
 * Fails the test on any uncaught error or Content-Security-Policy violation
 * (Trusted Types included) on this page. Error statuses are expected here,
 * since the reveal answers 401 and 404, so the console lines browsers log for
 * them are not counted.
 */
async function watch(page) {
  const problems = [];
  page.on('pageerror', (error) => problems.push(`uncaught: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    if (/Failed to load resource|status of 40[14]/.test(message.text())) return;
    problems.push(`console: ${message.text()}`);
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (event) => {
      console.error(`CSP violation: ${event.violatedDirective} ${event.blockedURI}`);
    });
  });
  return problems;
}

/** Composes a secret on the home page and returns the link it shows. */
async function createSecret(page, message, { passphrase } = {}) {
  await page.goto('/');
  await page.locator('[data-message]').fill(message);
  if (passphrase) await page.locator('[data-secret-form] [name="passphrase"]').fill(passphrase);
  await page.locator('[data-submit]').click();
  await expect(page.locator('[data-result]')).toBeVisible();
  return page.locator('[data-link]').inputValue();
}

const tokenOf = (link) => new URL(link).pathname.split('/').pop();
const storedKeys = (page) => page.evaluate(() => Object.keys(sessionStorage));

/** Clicks the reveal button and waits for whatever page comes back. */
async function submitReveal(page) {
  await Promise.all([page.waitForEvent('load'), page.locator('[data-reveal-submit]').click()]);
}

test('only ciphertext leaves the sender’s page, and the link opens exactly once', async ({ page, browser }) => {
  const problems = await watch(page);
  const message = `browser secret ${Date.now()} 🔥 café`;

  const created = page.waitForRequest((r) => r.url().endsWith('/api/secrets'));
  const link = await createSecret(page, message);
  const sent = (await created).postDataJSON();

  expect(sent.message).toBeUndefined();
  expect(sent.ciphertext).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(link).toMatch(/\/s\/[0-9a-f-]{36}#[A-Za-z0-9_-]{43}$/);

  const reader = await browser.newPage();
  const readerProblems = await watch(reader);
  const token = tokenOf(link);

  await reader.goto(link);
  await expect(reader.locator('[data-key-found]')).toBeVisible();
  // The key left the address bar as the page loaded, and waits in this tab's storage.
  expect(new URL(reader.url()).hash).toBe('');
  expect(await storedKeys(reader)).toEqual([`e2e-key:/s/${token}`]);

  await submitReveal(reader);
  await reader.locator('[data-reveal]').click(); // the shoulder-surfing mask
  await expect(reader.locator('#secret-body')).toHaveText(message);
  expect(await storedKeys(reader)).toEqual([]);

  // Back returns to the confirmation page, with the key nowhere.
  await reader.goBack();
  expect(new URL(reader.url()).hash).toBe('');
  expect(await storedKeys(reader)).toEqual([]);
  await expect(reader.locator('[data-key-found]')).toBeHidden();

  // The full link again, key included: the secret is gone.
  await reader.goto(link);
  await submitReveal(reader);
  await expect(reader.locator('h1')).toContainText('self-destructed');

  expect(problems).toEqual([]);
  expect(readerProblems).toEqual([]);
});

test('this site’s own POSTs carry its real Origin, which the check for older browsers relies on', async ({ page, browser }) => {
  // Under Referrer-Policy: no-referrer, browsers send "Origin: null" even from
  // the site's own pages, and the server could not tell them from another site.
  const created = page.waitForRequest((r) => r.url().endsWith('/api/secrets'));
  const link = await createSecret(page, `origin check ${Date.now()}`);
  const origin = new URL(page.url()).origin;
  expect(await (await created).headerValue('origin')).toBe(origin);

  const reader = await browser.newPage();
  await reader.goto(link);
  const revealed = reader.waitForRequest((r) => r.method() === 'POST');
  await submitReveal(reader);
  expect(await (await revealed).headerValue('origin')).toBe(origin);
});

test('the passphrase never reaches the server, and a wrong one costs an attempt, not the secret', async ({ page, browser }) => {
  const problems = await watch(page);
  const message = `protected ${Date.now()}`;
  const passphrase = 'correct horse';

  const created = page.waitForRequest((r) => r.url().endsWith('/api/secrets'));
  const link = await createSecret(page, message, { passphrase });
  const sent = (await created).postDataJSON();
  expect(sent.passphrase).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(JSON.stringify(sent)).not.toContain(passphrase);

  const reader = await browser.newPage();
  const readerProblems = await watch(reader);
  await reader.goto(link);

  await reader.getByText('I was given a passphrase').click();
  await reader.locator('#passphrase').fill('wrong guess');
  const wrongPost = reader.waitForRequest((r) => r.method() === 'POST');
  await submitReveal(reader);
  const wrongBody = (await wrongPost).postData() ?? '';

  expect(new URLSearchParams(wrongBody).get('passphrase')).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(wrongBody).not.toContain('wrong');
  await expect(reader.getByRole('alert')).toContainText('4 attempts left');

  await reader.locator('#passphrase').fill(passphrase);
  await submitReveal(reader);
  await reader.locator('[data-reveal]').click();
  await expect(reader.locator('#secret-body')).toHaveText(message);

  expect(problems).toEqual([]);
  expect(readerProblems).toEqual([]);
});

test('a link that lost its #key says so instead of showing ciphertext', async ({ page, browser }) => {
  const link = await createSecret(page, `keyless ${Date.now()}`);

  const reader = await browser.newPage();
  const readerProblems = await watch(reader);
  await reader.goto(link.split('#')[0]);
  await expect(reader.locator('[data-key-found]')).toBeHidden();

  await submitReveal(reader);
  await expect(reader.locator('#secret-body')).toContainText('missing its decryption key');
  expect(readerProblems).toEqual([]);
});

test('a browser that cannot use the link’s key is not allowed to reveal, so the secret survives', async ({ page, browser }) => {
  // No WebCrypto is what a plain-HTTP address gives. Revealing there would
  // burn the secret unread, and send a passphrase as typed instead of the
  // stand-in, which can never be right.
  const message = `no webcrypto ${Date.now()}`;
  const link = await createSecret(page, message);

  const stuck = await browser.newPage();
  const problems = await watch(stuck);
  await stuck.addInitScript(() => {
    Object.defineProperty(globalThis.crypto, 'subtle', { get: () => undefined, configurable: true });
  });
  const posts = [];
  stuck.on('request', (request) => {
    if (request.method() === 'POST') posts.push(request.url());
  });

  await stuck.goto(link);
  await expect(stuck.locator('[data-cannot-decrypt]')).toBeVisible();
  await expect(stuck.locator('[data-reveal-submit]')).toBeDisabled();
  // Enter in the passphrase field, and a scripted submit, are refused too.
  await stuck.getByText('I was given a passphrase').click();
  await stuck.locator('#passphrase').fill('typed passphrase');
  await stuck.locator('#passphrase').press('Enter');
  await stuck.locator('form[data-reveal-form]').evaluate((form) => form.requestSubmit());
  await stuck.waitForTimeout(500);
  expect(posts).toEqual([]);
  await expect(stuck.locator('[data-cannot-decrypt]')).toBeVisible();

  // A browser that can decrypt still finds the secret there.
  const reader = await browser.newPage();
  await reader.goto(link);
  await expect(reader.locator('[data-cannot-decrypt]')).toBeHidden();
  await submitReveal(reader);
  await reader.locator('[data-reveal]').click();
  await expect(reader.locator('#secret-body')).toHaveText(message);

  expect(problems).toEqual([]);
});

test('Trusted Types are enforced: the page cannot write HTML from a string', async ({ page }) => {
  await page.goto('/');
  const supported = await page.evaluate(() => 'trustedTypes' in window);
  test.skip(!supported, 'this engine has no Trusted Types yet');

  const outcome = await page.evaluate(() => {
    try {
      document.body.insertAdjacentHTML('beforeend', '<img src=x onerror=alert(1)>');
      return 'allowed';
    } catch (error) {
      return error.name;
    }
  });
  expect(outcome).toBe('TypeError');
});
