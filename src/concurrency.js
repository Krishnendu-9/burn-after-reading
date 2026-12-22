/**
 * Wraps an async function so that at most `limit` calls run at once. Later
 * calls wait in arrival order.
 *
 * A finishing call hands its slot straight to the next waiter rather than
 * freeing it, so a call arriving in between cannot slip past the queue and
 * push the count over the limit.
 *
 * @template {unknown[]} A
 * @template R
 * @param {number} limit
 * @param {(...args: A) => Promise<R>} fn
 * @returns {((...args: A) => Promise<R>) & { load: () => { running: number, waiting: number } }}
 */
export function limitConcurrency(limit, fn) {
  if (!Number.isInteger(limit) || limit < 1) {
    throw new RangeError(`limit must be a positive integer, got ${limit}`);
  }

  let running = 0;
  /** @type {(() => void)[]} */
  const waiting = [];

  /** @param {A} args */
  const limited = async (...args) => {
    if (running < limit) {
      running += 1;
    } else {
      await new Promise((resolve) => waiting.push(() => resolve(undefined)));
    }

    try {
      return await fn(...args);
    } finally {
      const next = waiting.shift();
      if (next) next();
      else running -= 1;
    }
  };

  return Object.assign(limited, { load: () => ({ running, waiting: waiting.length }) });
}
