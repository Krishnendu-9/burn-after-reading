import test from 'node:test';
import assert from 'node:assert/strict';

import { limitConcurrency, QueueFullError } from '../src/concurrency.js';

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

test('a queue bound that is not a whole number is refused', () => {
  assert.throws(() => limitConcurrency(1, async () => {}, { maxWaiting: -1 }), RangeError);
  assert.throws(() => limitConcurrency(1, async () => {}, { maxWaiting: 0.5 }), RangeError);
  assert.doesNotThrow(() => limitConcurrency(1, async () => {}, { maxWaiting: 0 }));
});

test('past maxWaiting, a call is refused at once and never runs', async () => {
  let calls = 0;
  const limited = limitConcurrency(
    1,
    async () => {
      calls += 1;
      await tick();
    },
    { maxWaiting: 2 }
  );

  const accepted = [limited(), limited(), limited()]; // one running, two waiting
  await assert.rejects(limited(), QueueFullError);
  assert.deepEqual(limited.load(), { running: 1, waiting: 2 });

  await Promise.all(accepted);
  assert.equal(calls, 3, 'the refused call never ran');

  // With the queue drained there is room again.
  await limited();
  assert.equal(calls, 4);
});

test('with maxWaiting 0, only free slots are taken and nothing queues', async () => {
  const limited = limitConcurrency(2, () => tick(), { maxWaiting: 0 });
  const running = [limited(), limited()];
  await assert.rejects(limited(), QueueFullError);
  await Promise.all(running);
});

test('a waiting call whose signal aborts leaves the queue without running', async () => {
  const ran = [];
  const limited = limitConcurrency(
    1,
    async (name) => {
      ran.push(name);
      await tick();
    },
    { maxWaiting: 1 }
  );

  const first = limited.withSignal(undefined, 'first');
  const controller = new AbortController();
  const abandoned = limited.withSignal(controller.signal, 'abandoned');
  assert.deepEqual(limited.load(), { running: 1, waiting: 1 });

  controller.abort();
  await assert.rejects(abandoned, { name: 'AbortError' });
  assert.deepEqual(limited.load(), { running: 1, waiting: 0 }, 'its place is free');

  // The freed place can be taken, and the slot still passes to it in order.
  const next = limited('next');
  await Promise.all([first, next]);
  assert.deepEqual(ran, ['first', 'next']);
  assert.deepEqual(limited.load(), { running: 0, waiting: 0 });
});

test('any waiter can leave, not only the first in line', { timeout: 2000 }, async () => {
  const ran = [];
  const limited = limitConcurrency(1, async (name) => {
    ran.push(name);
    await tick();
  });

  const controller = new AbortController();
  const calls = [
    limited.withSignal(undefined, 'running'),
    limited.withSignal(undefined, 'first in line'),
    limited.withSignal(controller.signal, 'second in line'),
    limited.withSignal(undefined, 'third in line')
  ];
  controller.abort();

  const outcomes = await Promise.allSettled(calls);
  assert.equal(outcomes[2].status, 'rejected');
  assert.deepEqual(ran, ['running', 'first in line', 'third in line']);
  assert.deepEqual(limited.load(), { running: 0, waiting: 0 });
});

test('a signal that aborts after its call has started changes nothing', async () => {
  const limited = limitConcurrency(1, async () => {
    await tick();
    return 'finished';
  });
  const controller = new AbortController();
  const call = limited.withSignal(controller.signal);
  controller.abort();
  assert.equal(await call, 'finished');
  assert.deepEqual(limited.load(), { running: 0, waiting: 0 });
});

test('a signal that has already aborted never runs, even with a slot free', async () => {
  let calls = 0;
  const limited = limitConcurrency(1, async () => {
    calls += 1;
  });
  await assert.rejects(limited.withSignal(AbortSignal.abort()), { name: 'AbortError' });
  assert.equal(calls, 0);
  assert.deepEqual(limited.load(), { running: 0, waiting: 0 });
});
