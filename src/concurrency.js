/**
 * Thrown instead of queueing a call when the queue is already full. Nothing
 * was started, so the caller can turn the request away and lose nothing.
 */
export class QueueFullError extends Error {
  constructor() {
    super('Too many calls are already waiting');
    this.name = 'QueueFullError';
  }
}

/**
 * Wraps an async function so that at most `limit` calls run at once. Later
 * calls wait in arrival order.
 *
 * A finishing call hands its slot straight to the next waiter rather than
 * freeing it, so a call arriving in between cannot slip past the queue and
 * push the count over the limit.
 *
 * The queue is bounded: past `maxWaiting` waiting calls, a new one rejects at
 * once with QueueFullError. Without a bound, a burst spread over many addresses
 * grows the queue, and every request's wait with it, for as long as it lasts.
 * A call whose `signal` aborts while it waits leaves the queue without running:
 * a client that has gone away should not keep a thread busy.
 *
 * @template {unknown[]} A
 * @template R
 * @param {number} limit
 * @param {(...args: A) => Promise<R>} fn
 * @param {{ maxWaiting?: number }} [options]
 * @returns {((...args: A) => Promise<R>) & {
 *   withSignal: (signal: AbortSignal | undefined, ...args: A) => Promise<R>,
 *   load: () => { running: number, waiting: number }
 * }}
 */
export function limitConcurrency(limit, fn, { maxWaiting = Infinity } = {}) {
  if (!Number.isInteger(limit) || limit < 1) {
    throw new RangeError(`limit must be a positive integer, got ${limit}`);
  }
  if (!(maxWaiting === Infinity || (Number.isInteger(maxWaiting) && maxWaiting >= 0))) {
    throw new RangeError(`maxWaiting must be a whole number, got ${maxWaiting}`);
  }

  let running = 0;
  /** @type {(() => void)[]} */
  const waiting = [];

  /**
   * @param {AbortSignal | undefined} signal
   * @param {A} args
   */
  const run = async (signal, ...args) => {
    signal?.throwIfAborted();

    if (running < limit) {
      running += 1;
    } else {
      if (waiting.length >= maxWaiting) throw new QueueFullError();

      await new Promise((resolve, reject) => {
        const start = () => {
          signal?.removeEventListener('abort', leave);
          resolve(undefined);
        };
        const leave = () => {
          const index = waiting.indexOf(start);
          if (index !== -1) waiting.splice(index, 1);
          reject(signal?.reason);
        };
        waiting.push(start);
        signal?.addEventListener('abort', leave, { once: true });
      });
    }

    try {
      return await fn(...args);
    } finally {
      const next = waiting.shift();
      if (next) next();
      else running -= 1;
    }
  };

  /** @param {A} args */
  const limited = (...args) => run(undefined, ...args);

  return Object.assign(limited, {
    withSignal: run,
    load: () => ({ running, waiting: waiting.length })
  });
}
