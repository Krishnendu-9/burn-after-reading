import { defineConfig, devices } from '@playwright/test';

// One server per browser, each with its own database, so the three engines
// never share a rate-limit budget. `npm run test:browser` builds first.
const browsers = [
  { name: 'chromium', device: devices['Desktop Chrome'], port: 3101 },
  { name: 'firefox', device: devices['Desktop Firefox'], port: 3102 },
  { name: 'webkit', device: devices['Desktop Safari'], port: 3103 }
];

// Also named in browser/a11y.spec.js.
const DEMO_PORT = 3104;

export default defineConfig({
  testDir: 'browser',
  fullyParallel: false,
  // Generous: Playwright's WebKit build for Windows takes several seconds per
  // page load, and each test here loads five or six.
  timeout: 180_000,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { trace: 'retain-on-failure' },
  projects: browsers.map(({ name, device, port }) => ({
    name,
    use: { ...device, baseURL: `http://localhost:${port}` }
  })),
  webServer: [
    ...browsers.map(({ port }) => ({ port, env: {} })),
    // A public-demo instance, for the accessibility check of its banner.
    { port: DEMO_PORT, env: { DEMO_MODE: '1' } }
  ].map(({ port, env }) => ({
    command: `node browser/serve.js ${port}`,
    url: `http://localhost:${port}/healthz`,
    env: { ...process.env, ...env },
    reuseExistingServer: false,
    stdout: 'ignore',
    stderr: 'pipe'
  }))
});
