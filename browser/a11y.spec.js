// Every page the app renders, checked with axe-core against WCAG 2.1 A and
// AA, in light and dark mode. Chromium only: axe's verdicts don't depend on
// the engine, and one run per page keeps this quick.
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test.skip(({ browserName }) => browserName !== 'chromium', 'axe runs once, in Chromium');

const WCAG = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/** Fails with a readable list of every violation on the current page. */
async function expectAccessible(page, label) {
  // Entrance animations fade content in, so contrast is measured once every
  // animation that ends has ended. A fixed pause was not enough on a busy
  // machine: axe caught a card mid-fade. The endless ones (the flame's glow)
  // are decorative and hold no text.
  await page.evaluate(() =>
    Promise.all(
      document
        .getAnimations()
        .filter((animation) => animation.effect?.getComputedTiming().iterations !== Infinity)
        .map((animation) => animation.finished)
    )
  );
  const { violations } = await new AxeBuilder({ page }).withTags(WCAG).analyze();
  const summary = violations.map(
    (v) => `${v.id} (${v.impact}): ${v.help}\n    ${v.nodes.map((n) => n.target.join(' ')).join('\n    ')}`
  );
  expect(summary, `${label}\n${summary.join('\n')}`).toEqual([]);
}

/** Creates a secret through the form and returns its link. */
async function createSecret(page, { passphrase } = {}) {
  await page.goto('/');
  await page.locator('[data-message]').fill(`a11y ${Date.now()}`);
  if (passphrase) await page.locator('[data-secret-form] [name="passphrase"]').fill(passphrase);
  await page.locator('[data-submit]').click();
  await expect(page.locator('[data-result]')).toBeVisible();
  return page.locator('[data-link]').inputValue();
}

for (const colorScheme of ['light', 'dark']) {
  test.describe(`${colorScheme} mode`, () => {
    test.use({ colorScheme });

    test('the compose form and the link it produces', async ({ page }) => {
      await page.goto('/');
      await expectAccessible(page, 'compose form');

      await createSecret(page, { passphrase: 'a11y passphrase' });
      await expectAccessible(page, 'result panel');
    });

    test('the warning for a link this browser cannot decrypt', async ({ page, browser }) => {
      const link = await createSecret(page);
      const context = await browser.newContext({ colorScheme });
      await context.addInitScript(() => {
        Object.defineProperty(globalThis.crypto, 'subtle', { get: () => undefined, configurable: true });
      });
      const reader = await context.newPage();
      await reader.goto(link);
      await expect(reader.locator('[data-cannot-decrypt]')).toBeVisible();
      await expectAccessible(reader, 'confirmation page, key unusable here');
    });

    test('the public-demo banner', async ({ page }) => {
      // The DEMO_MODE=1 server playwright.config.js starts on this port.
      await page.goto('http://localhost:3104/');
      await expect(page.locator('[data-demo-banner]')).toBeVisible();
      await expectAccessible(page, 'compose form with the demo banner');
    });

    test('the confirmation, wrong-passphrase, secret and destroyed pages', async ({ page, browser }) => {
      const link = await createSecret(page, { passphrase: 'a11y passphrase' });
      // axe needs a page from an explicit context, not browser.newPage().
      const context = await browser.newContext({ colorScheme });
      const reader = await context.newPage();

      const submit = () =>
        Promise.all([reader.waitForEvent('load'), reader.locator('[data-reveal-submit]').click()]);

      await test.step('confirmation page', async () => {
        await reader.goto(link);
        await expectAccessible(reader, 'confirmation page');
      });

      await test.step('wrong-passphrase page', async () => {
        await reader.getByText('I was given a passphrase').click();
        await reader.locator('#passphrase').fill('wrong guess');
        await submit();
        await expectAccessible(reader, 'wrong-passphrase page');
      });

      await test.step('secret page', async () => {
        await reader.locator('#passphrase').fill('a11y passphrase');
        await submit();
        await expectAccessible(reader, 'secret page (masked)');
        await reader.locator('[data-reveal]').click();
        await expectAccessible(reader, 'secret page (revealed)');
      });

      await test.step('destroyed page', async () => {
        // Away first: from the secret page, the link differs only in its
        // #fragment, which the browser treats as a scroll, not a navigation.
        await reader.goto('/');
        await reader.goto(link);
        await submit();
        await expectAccessible(reader, 'destroyed page');
      });
    });
  });
}
