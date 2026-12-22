import crypto from 'node:crypto';

// `npm run keygen` prints a SECRET_KEY line; `npm run keygen -- --metrics`
// prints a METRICS_TOKEN line instead.
const forMetrics = process.argv.includes('--metrics');
const value = crypto.randomBytes(32).toString('hex');

console.log('\nAdd this line to your .env file:\n');
console.log(`${forMetrics ? 'METRICS_TOKEN' : 'SECRET_KEY'}=${value}\n`);
console.log(
  forMetrics
    ? 'Your scraper sends it as "Authorization: Bearer <token>" to GET /metrics.\n'
    : 'Changing this key without moving the old one to SECRET_KEY_PREVIOUS makes\n' +
        'every secret already in the database unreadable.\n'
);
