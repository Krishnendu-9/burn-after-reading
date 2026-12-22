/**
 * Operator metrics in Prometheus' text format.
 *
 * Counts only: no label ever carries a token, an address or anything from a
 * request. They are still not public. Someone holding a link and watching
 * `bar_secrets_revealed_total` could see the moment their recipient opened it,
 * which is exactly the read receipt the two-step reveal avoids, so the
 * endpoint exists only when METRICS_TOKEN is set and answers only to it.
 *
 * Counters are per process and start at zero on boot, as Prometheus expects.
 */

/** @type {Map<string, { help: string, type: 'counter' | 'gauge', values: Map<string, number> }>} */
const families = new Map();

/**
 * @param {string} name
 * @param {'counter' | 'gauge'} type
 * @param {string} help
 */
function family(name, type, help) {
  let metric = families.get(name);
  if (!metric) {
    metric = { help, type, values: new Map() };
    families.set(name, metric);
  }
  return metric;
}

/** @param {Record<string, string>} labels */
function labelText(labels) {
  const entries = Object.entries(labels);
  if (entries.length === 0) return '';
  return `{${entries.map(([key, value]) => `${key}="${value}"`).join(',')}}`;
}

/**
 * @param {string} name
 * @param {string} help
 * @returns {(labels?: Record<string, string>, by?: number) => void}
 */
function counter(name, help) {
  const metric = family(name, 'counter', help);
  return (labels = {}, by = 1) => {
    const key = labelText(labels);
    metric.values.set(key, (metric.values.get(key) ?? 0) + by);
  };
}

export const metrics = {
  created: counter('bar_secrets_created_total', 'Secrets stored, by how they were encrypted.'),
  revealed: counter('bar_secrets_revealed_total', 'Secrets handed to a reader and deleted.'),
  wrongPassphrase: counter('bar_passphrase_failures_total', 'Wrong or missing passphrases.'),
  destroyed: counter('bar_secrets_destroyed_total', 'Secrets deleted unread, by reason.'),
  unreadable: counter('bar_secrets_unreadable_total', 'Reveals the server could not decrypt.'),
  expired: counter('bar_secrets_expired_total', 'Expired secrets removed by the sweep.'),
  storageFull: counter(
    'bar_storage_full_total',
    'Creates refused because storage, or its share for long-lived secrets, was full.'
  ),
  busy: counter(
    'bar_busy_total',
    'Requests turned away because too many passphrase derivations were waiting.'
  ),
  rateLimited: counter('bar_rate_limited_total', 'Requests refused by a rate limiter.')
};

/** @type {Map<string, { help: string, read: () => number }>} */
const gauges = new Map();

/**
 * A value read at scrape time, such as the number of stored rows.
 * @param {string} name
 * @param {string} help
 * @param {() => number} read
 */
export function gauge(name, help, read) {
  gauges.set(name, { help, read });
}

/** The whole exposition, ready to serve as text/plain; version=0.0.4. */
export function renderMetrics() {
  const lines = [];

  for (const [name, { help, type, values }] of families) {
    lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
    if (values.size === 0) lines.push(`${name} 0`);
    for (const [labels, value] of values) lines.push(`${name}${labels} ${value}`);
  }

  for (const [name, { help, read }] of gauges) {
    let value;
    try {
      value = read();
    } catch {
      continue; // A gauge that cannot be read is left out, not reported as 0.
    }
    lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} gauge`, `${name} ${value}`);
  }

  return `${lines.join('\n')}\n`;
}
