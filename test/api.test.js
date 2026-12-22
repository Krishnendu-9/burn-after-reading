import test, { before, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';

import { bootTestApp, createSecret, createEncryptedSecret } from './helpers.js';

const METRICS_TOKEN = 'm'.repeat(40);

let app;
let e2e;

before(async () => {
  app = await bootTestApp({ metricsToken: METRICS_TOKEN });
  e2e = await import('../src/client/e2e.js');
});

beforeEach(() => {
  app.db.db.prepare('DELETE FROM rate_limits').run();
});

after(async () => {
  await app.close();
});

/** POST /api/secrets/:token/reveal, as the CLI does. */
async function revealJson(token, body = {}, headers = {}) {
  const response = await fetch(app.url(`/api/secrets/${token}/reveal`), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body)
  });
  return { status: response.status, body: await response.json() };
}

/* ------------------------------------------------------------ JSON reveal */

test('the JSON reveal returns a plaintext secret once, then reports it gone', async () => {
  const { body } = await createSecret(app, 'json-reveal');

  const first = await revealJson(body.token);
  assert.equal(first.status, 200);
  assert.equal(first.body.status, 'ok');
  assert.equal(first.body.message, 'json-reveal');
  assert.equal(first.body.endToEnd, false);
  assert.match(first.body.createdAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);

  const second = await revealJson(body.token);
  assert.equal(second.status, 404);
  assert.equal(second.body.status, 'gone');
  assert.equal(second.body.message, undefined);
});

test('an end-to-end secret comes back as ciphertext only the link key opens', async () => {
  const { body, key } = await createEncryptedSecret(app, 'json-e2e 🔥');

  const { status, body: revealed } = await revealJson(body.token);
  assert.equal(status, 200);
  assert.equal(revealed.endToEnd, true);
  assert.equal(revealed.message, undefined);
  assert.equal(await e2e.decryptMessage(revealed.ciphertext, key), 'json-e2e 🔥');
});

test('a protected secret counts down, then opens with the stand-in', async () => {
  const { body, standIn } = await createEncryptedSecret(app, 'json-protected', {
    passphrase: 'open sesame'
  });

  const none = await revealJson(body.token);
  assert.equal(none.status, 401);
  assert.equal(none.body.attemptsLeft, 4);

  const wrong = await revealJson(body.token, { passphrase: 'not the stand-in' });
  assert.equal(wrong.body.attemptsLeft, 3);

  const right = await revealJson(body.token, { passphrase: standIn });
  assert.equal(right.status, 200);
});

test('five wrong passphrases destroy it, and say so', async () => {
  const { body } = await createSecret(app, 'json-exhausted', { passphrase: 'the-real-one' });

  for (let i = 0; i < 4; i += 1) {
    assert.equal((await revealJson(body.token, { passphrase: 'nope' })).status, 401);
  }
  const last = await revealJson(body.token, { passphrase: 'nope' });
  assert.equal(last.status, 404);
  assert.equal(last.body.status, 'exhausted');
  assert.equal(app.db.countLive(body.token), 0);
});

test('a cross-site JSON reveal is refused and leaves the secret alone', async () => {
  const { body } = await createSecret(app, 'json-csrf');

  const refused = await revealJson(body.token, {}, { 'Sec-Fetch-Site': 'cross-site' });
  assert.equal(refused.status, 403);
  assert.equal(app.db.countLive(body.token), 1);
});

test('something that is not a token, and unknown API paths, answer in JSON', async () => {
  const bad = await revealJson('not-a-token');
  assert.equal(bad.status, 404);
  assert.equal(bad.body.status, 'gone');

  const unknown = await fetch(app.url('/api/nothing-here'));
  assert.equal(unknown.status, 404);
  assert.match(unknown.headers.get('content-type'), /json/);
});

/* ------------------------------------------------------- daily create cap */

test('one address cannot exceed its daily budget of creates', async () => {
  await createSecret(app, 'counted');
  // Jump the day's count to its limit rather than making 100 requests, which
  // the 15-minute limiter would stop first.
  const { changes } = app.db.db
    .prepare("UPDATE rate_limits SET hits = 100 WHERE key LIKE 'create-daily:%'")
    .run();
  assert.equal(changes, 1);

  const { status, body } = await createSecret(app, 'one too many');
  assert.equal(status, 429);
  assert.match(body.error, /today/);
});

/* ---------------------------------------------------------------- metrics */

const scrape = (authorization) =>
  fetch(app.url('/metrics'), { headers: authorization ? { Authorization: authorization } : {} });

test('/metrics answers only to the configured bearer token', async () => {
  assert.equal((await scrape()).status, 401);
  assert.equal((await scrape(`Bearer ${'x'.repeat(40)}`)).status, 401);
  assert.equal((await scrape(METRICS_TOKEN)).status, 401, 'the Bearer scheme is required');

  const ok = await scrape(`Bearer ${METRICS_TOKEN}`);
  assert.equal(ok.status, 200);
  assert.match(ok.headers.get('content-type'), /^text\/plain; version=0\.0\.4/);
});

test('metrics count what happened and never carry a token', async () => {
  const value = (text, series) => {
    const line = text.split('\n').find((l) => l.startsWith(`${series} `));
    return line ? Number(line.split(' ').at(-1)) : 0;
  };
  const read = async () => (await scrape(`Bearer ${METRICS_TOKEN}`)).text();

  const before = await read();
  const { body } = await createSecret(app, 'metered');
  await revealJson(body.token);
  const after = await read();

  const created = 'bar_secrets_created_total{end_to_end="false",protected="false"}';
  assert.equal(value(after, created) - value(before, created), 1);
  assert.equal(value(after, 'bar_secrets_revealed_total') - value(before, 'bar_secrets_revealed_total'), 1);
  assert.match(after, /^bar_secrets_stored \d+$/m);
  assert.match(after, /^bar_scrypt_waiting 0$/m);
  assert.ok(!after.includes(body.token));
  assert.doesNotMatch(after, /[0-9a-f]{8}-[0-9a-f]{4}-/);
});

test('without METRICS_TOKEN there is no /metrics, and a short token is refused', async () => {
  const { createApp } = await import('../src/app.js');

  assert.throws(
    () => createApp({ baseUrl: 'http://127.0.0.1', metricsToken: 'too-short' }),
    /at least 32 characters/
  );

  const plain = createApp({ baseUrl: 'http://127.0.0.1', logRequests: false }).listen(0);
  await new Promise((resolve) => plain.once('listening', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${plain.address().port}/metrics`, {
      headers: { Authorization: `Bearer ${METRICS_TOKEN}` }
    });
    assert.equal(response.status, 404);
  } finally {
    await new Promise((resolve) => plain.close(resolve));
  }
});

/* ------------------------------------------- what the counters say, exactly */

/** The value of one series in a scrape, 0 when it is absent. */
const series = (text, name) => {
  const line = text.split('\n').find((l) => l.startsWith(`${name} `));
  return line ? Number(line.split(' ').at(-1)) : 0;
};
const readMetrics = async () => (await scrape(`Bearer ${METRICS_TOKEN}`)).text();

test('a secret destroyed by wrong passphrases is counted as destroyed, and every guess as a failure', async () => {
  const before = await readMetrics();
  const { body } = await createSecret(app, 'metered-exhaustion', { passphrase: 'the-real-one' });
  for (let i = 0; i < 5; i += 1) await revealJson(body.token, { passphrase: 'nope' });
  const after = await readMetrics();

  const destroyed = 'bar_secrets_destroyed_total{reason="attempts"}';
  assert.equal(series(after, destroyed) - series(before, destroyed), 1);
  assert.equal(
    series(after, 'bar_passphrase_failures_total') - series(before, 'bar_passphrase_failures_total'),
    5
  );
});

test('the scrape is valid exposition format: HELP and TYPE for every family, zeros included', async () => {
  const text = await readMetrics();

  for (const family of ['bar_secrets_created_total', 'bar_storage_full_total', 'bar_secrets_stored']) {
    assert.match(text, new RegExp(String.raw`^# HELP ${family} \S`, 'm'), family);
    assert.match(text, new RegExp(`^# TYPE ${family} (counter|gauge)$`, 'm'), family);
  }
  assert.match(text, /^bar_storage_full_total 0$/m, 'a counter that never fired reads 0');
  assert.match(text, /^bar_scrypt_running 0$/m);
  assert.ok(text.endsWith('\n'));
});

test('a refusal by a rate limiter is counted under that limiter', async () => {
  await createSecret(app, 'counted');
  app.db.db.prepare("UPDATE rate_limits SET hits = 100 WHERE key LIKE 'create-daily:%'").run();
  const before = series(await readMetrics(), 'bar_rate_limited_total{limiter="create-daily"}');

  assert.equal((await createSecret(app, 'refused')).status, 429);
  const after = series(await readMetrics(), 'bar_rate_limited_total{limiter="create-daily"}');
  assert.equal(after - before, 1);
});

test('a metrics token of exactly 32 characters is enough', async () => {
  const { createApp } = await import('../src/app.js');

  assert.doesNotThrow(() => createApp({ baseUrl: 'http://127.0.0.1', metricsToken: 'x'.repeat(32) }));
  assert.throws(
    () => createApp({ baseUrl: 'http://127.0.0.1', metricsToken: 'x'.repeat(31) }),
    /at least 32/
  );
});

test('an unknown page answers with the HTML "destroyed" page, not JSON', async () => {
  const response = await fetch(app.url('/no/such/page'));

  assert.equal(response.status, 404);
  assert.match(response.headers.get('content-type'), /html/);
  assert.match(await response.text(), /self-destructed/);
});

/* ------------------------------------------------- apps built differently */

/** Starts a second app with other options and returns a URL builder. */
async function otherApp(options) {
  const { createApp } = await import('../src/app.js');
  const server = createApp({ baseUrl: 'http://127.0.0.1', logRequests: false, ...options }).listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  return {
    url: (pathname) => `http://127.0.0.1:${server.address().port}${pathname}`,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

test('HSTS is sent over HTTPS only, and HTTPS is only believed from a trusted proxy', async () => {
  const proxied = await otherApp({ trustProxy: 1 });
  const direct = await otherApp({ trustProxy: false });
  const hsts = async (target, headers = {}) =>
    (await fetch(target.url('/'), { headers })).headers.get('strict-transport-security');

  try {
    assert.match(await hsts(proxied, { 'X-Forwarded-Proto': 'https' }), /max-age=31536000/);
    assert.equal(await hsts(proxied), null, 'plain HTTP must not pin the host');
    assert.equal(await hsts(direct, { 'X-Forwarded-Proto': 'https' }), null, 'a forged header changes nothing');
  } finally {
    await proxied.close();
    await direct.close();
  }
});

test('creates are counted per IPv6 /48, so one allocation cannot multiply its budget', async () => {
  // A single /48 holds 256 /56 networks. Counted per /56, each would get its
  // own 20 creates per 15 minutes and 100 a day.
  const proxied = await otherApp({ trustProxy: 1 });
  const create = (address) =>
    fetch(proxied.url('/api/secrets'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': address },
      body: JSON.stringify({ message: 'from somewhere in one /48' })
    });

  try {
    for (let i = 1; i <= 20; i += 1) {
      const network = i.toString(16).padStart(2, '0');
      const response = await create(`2001:db8:aaaa:${network}00::1`);
      assert.equal(response.status, 201, `create ${i}`);
    }
    // A 21st /56 in the same /48 shares the spent budget.
    assert.equal((await create('2001:db8:aaaa:ff00::1')).status, 429);
    // Another /48 has its own.
    assert.equal((await create('2001:db8:bbbb::1')).status, 201);
  } finally {
    await proxied.close();
  }
});

test('reveals are still counted per /56, so neighbours in a /48 keep their own budget', async () => {
  const proxied = await otherApp({ trustProxy: 1 });
  const open = (address) =>
    fetch(proxied.url(`/s/${crypto.randomUUID()}`), { headers: { 'X-Forwarded-For': address } });

  try {
    for (let i = 0; i < 60; i += 1) await (await open('2001:db8:cccc:0100::1')).text();
    assert.equal((await open('2001:db8:cccc:0100::2')).status, 429, 'same /56');
    assert.equal((await open('2001:db8:cccc:0200::1')).status, 200, 'another /56 in the /48');
  } finally {
    await proxied.close();
  }
});

test('the request log names every reveal path /s/:token, whatever its spelling', async () => {
  const logged = await otherApp({ logRequests: true });
  const token = '6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f';
  const lines = [];
  const levels = [];
  const real = { log: console.log, warn: console.warn, error: console.error };
  for (const method of ['log', 'warn', 'error']) {
    console[method] = (...args) => {
      lines.push(args.join(' '));
      levels.push(method);
    };
  }

  try {
    await fetch(logged.url(`/s/${token}`));
    await fetch(logged.url(`/S/${token.toUpperCase()}`), { redirect: 'manual' });
    await fetch(logged.url('/'));
    await fetch(logged.url('/no/such/page'));
    await new Promise((resolve) => setTimeout(resolve, 50)); // the log line is written on 'finish'
  } finally {
    Object.assign(console, real);
    await logged.close();
  }

  const requests = lines.filter((line) => line.startsWith('[req]'));
  assert.equal(requests.length, 4, lines.join('\n'));
  assert.match(requests[0], /^\[req\] GET \/s\/:token 200 \d+\.\dms$/);
  assert.match(requests[1], /^\[req\] GET \/s\/:token 301 /);
  assert.match(requests[2], /^\[req\] GET \/ 200 /);
  assert.match(requests[3], /^\[req\] GET \/no\/such\/page 404 /);

  // Routine requests are info, a 4xx is worth a warning.
  assert.deepEqual(levels, ['log', 'log', 'log', 'warn']);
  // A real duration: a few milliseconds, not a sum or a product of clocks.
  const ms = Number(requests[0].match(/ (\d+\.\d)ms$/)[1]);
  assert.ok(ms >= 0 && ms < 5_000, `${ms}ms`);
  assert.ok(!lines.join('\n').toLowerCase().includes(token), 'the token never reaches the log');
});
