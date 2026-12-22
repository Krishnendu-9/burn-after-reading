/**
 * Loads ./.env with Node's own parser. server.js imports this first, so the
 * modules that read configuration at load time (db.js, crypto.js) see it.
 * Values already in the environment win; a missing file is fine.
 */
try {
  process.loadEnvFile();
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
