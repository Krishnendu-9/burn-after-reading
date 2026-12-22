import test from 'node:test';
import assert from 'node:assert/strict';

import { limitConcurrency } from '../src/concurrency.js';

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

test('never runs more than the limit at once, and finishes everything', async () => {
  let active = 0;
  let peak = 0;
  const limited = limitConcurrency(3, async (value) => {
    active += 1;
    peak = Math.max(peak, active);
    await tick();
    active -= 1;
    return value * 2;
  });

  const results = await Promise.all(Array.from({ length: 20 }, (_, i) => limited(i)));

  assert.equal(peak, 3);
  assert.deepEqual(results, Array.from({ length: 20 }, (_, i) => i * 2));
});

test('queued calls start in arrival order', async () => {
  const started = [];
  const limited = limitConcurrency(1, async (value) => {
    started.push(value);
    await tick();
  });

  await Promise.all([1, 2, 3, 4].map((value) => limited(value)));
  assert.deepEqual(started, [1, 2, 3, 4]);
});

test('a rejection frees its slot for the next call', async () => {
  const limited = limitConcurrency(1, async (fail) => {
    await tick();
    if (fail) throw new Error('wrong passphrase');
    return 'ok';
  });

  const [first, second] = await Promise.allSettled([limited(true), limited(false)]);
  assert.equal(first.status, 'rejected');
  assert.equal(second.value, 'ok');
});

test('a call made the moment a slot frees waits behind the queue', async () => {
  let active = 0;
  let peak = 0;
  const order = [];
  const limited = limitConcurrency(1, async (name) => {
    active += 1;
    peak = Math.max(peak, active);
    order.push(name);
    await tick();
    active -= 1;
  });

  const first = limited('first');
  const queued = limited('queued');
  // Fired from inside the first call's settlement, the earliest moment there is.
  const late = first.then(() => limited('late'));

  await Promise.all([first, queued, late]);
  assert.equal(peak, 1);
  assert.deepEqual(order, ['first', 'queued', 'late']);
});

test('load() reports running and waiting calls', async () => {
  const limited = limitConcurrency(2, () => tick());
  const calls = [limited(), limited(), limited()];

  assert.deepEqual(limited.load(), { running: 2, waiting: 1 });
  await Promise.all(calls);
  assert.deepEqual(limited.load(), { running: 0, waiting: 0 });
});

test('a limit below one is refused', () => {
  assert.throws(() => limitConcurrency(0, async () => {}), RangeError);
  assert.throws(() => limitConcurrency(1.5, async () => {}), RangeError);
});
