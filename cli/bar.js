#!/usr/bin/env node
/**
 * Command-line client. Encrypts end to end with the same module the web page
 * runs (src/client/e2e.js), so links made here open in the browser and the
 * other way round. The wire format is in docs/protocol.md.
 */
import fs from 'node:fs';
import { parseArgs } from 'node:util';

import { encryptMessage, decryptMessage, passphraseVerifier } from '../src/client/e2e.js';

const USAGE = `Usage:
  bar send [--server URL] [--ttl 1h|1d|7d] [--passphrase] [FILE]
  bar read [--passphrase] LINK

send   Encrypts FILE (or standard input) on this machine and prints a one-time
       link. The key is only in the link's #fragment; the server never sees it.
read   Reveals the secret behind LINK, destroying it, and prints it.

Options:
  --server URL    Server to create the secret on (default $BAR_SERVER, or
                  http://localhost:3000). read uses the link's own server.
  --ttl           How long an unread secret lives: 1h, 1d (default) or 7d.
  --passphrase    Ask for a passphrase (hidden). Taken from $BAR_PASSPHRASE
                  instead when that is set, and required there when standard
                  input is not a terminal. Never accepted as an argument,
                  where other users could read it in the process list.

Exit codes: 0 ok · 1 error · 2 wrong passphrase, still unread · 3 gone`;

const TTL_HOURS = { '1h': 1, '1d': 24, '7d': 168 };
const MAX_LENGTH = 10_000;

class CliError extends Error {
  constructor(message, exitCode = 1) {
    super(message);
    this.exitCode = exitCode;
  }
}

const say = (text) => process.stderr.write(`${text}\n`);

try {
  await main(process.argv.slice(2));
} catch (error) {
  if (error instanceof CliError) {
    say(`bar: ${error.message}`);
    process.exitCode = error.exitCode;
  } else {
    say(`bar: ${error?.message ?? error}`);
    process.exitCode = 1;
  }
}

async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        server: { type: 'string' },
        ttl: { type: 'string', default: '1d' },
        passphrase: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false }
      }
    });
  } catch (error) {
    throw new CliError(`${error.message}\n\n${USAGE}`);
  }

  const { values, positionals } = parsed;
  const [command, target, ...extra] = positionals;

  if (values.help || !command) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }
  if (extra.length > 0) throw new CliError(`unexpected argument: ${extra[0]}`);

  if (command === 'send') return send(values, target);
  if (command === 'read') return read(values, target);
  throw new CliError(`unknown command "${command}"\n\n${USAGE}`);
}

/* -------------------------------------------------------------------- send */

async function send(options, file) {
  const ttlHours = TTL_HOURS[options.ttl];
  if (!ttlHours) throw new CliError(`--ttl must be 1h, 1d or 7d, not "${options.ttl}"`);

  const server = (options.server ?? process.env.BAR_SERVER ?? 'http://localhost:3000').replace(
    /\/+$/,
    ''
  );
  const message = file ? readFile(file) : await readStdin();
  if (!message.trim()) throw new CliError('nothing to send: the message is empty');
  if (message.length > MAX_LENGTH) {
    throw new CliError(`the message is ${message.length} characters; the limit is ${MAX_LENGTH}`);
  }

  const passphrase = options.passphrase ? await getPassphrase({ confirm: true }) : null;

  const { ciphertext, key } = await encryptMessage(message);
  const request = { ciphertext, ttlHours };
  if (passphrase) request.passphrase = await passphraseVerifier(passphrase, key);

  const { status, body } = await post(`${server}/api/secrets`, request);
  if (status !== 201) throw new CliError(body.error ?? `the server answered ${status}`);

  process.stdout.write(`${body.url}#${key}\n`);
  // What the server granted, which a demo server caps below what was asked.
  const granted = Number(body.expiresInHours) || ttlHours;
  say(
    `One-time link; unread, it expires after ${hoursLabel(granted)}.` +
      (granted < ttlHours ? ` (The server allows no more than that; you asked for ${options.ttl}.)` : '') +
      (body.protected ? ' Send the passphrase over a different channel.' : '')
  );
}

/** @param {number} hours */
function hoursLabel(hours) {
  if (hours % 24 === 0) return hours === 24 ? '1 day' : `${hours / 24} days`;
  return hours === 1 ? '1 hour' : `${hours} hours`;
}

function readFile(file) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch (error) {
    throw new CliError(`cannot read ${file} (${error.code ?? error.message})`);
  }
}

async function readStdin() {
  if (process.stdin.isTTY) say('Type the secret, then Ctrl+D (Ctrl+Z, Enter on Windows):');
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  // `echo secret | bar send` adds a newline the sender never meant to share.
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
}

/* -------------------------------------------------------------------- read */

async function read(options, link) {
  if (!link) throw new CliError(`read needs a link\n\n${USAGE}`);

  let url;
  try {
    url = new URL(link);
  } catch {
    throw new CliError('that is not a link');
  }
  const token = url.pathname.match(/^\/s\/([0-9a-f-]{36})\/?$/i)?.[1]?.toLowerCase();
  if (!token) throw new CliError('that is not a secret link (expected …/s/<token>#<key>)');
  const key = url.hash.length > 1 ? url.hash.slice(1) : null;

  let passphrase = '';
  if (options.passphrase) {
    const typed = await getPassphrase({ confirm: false });
    // As the web page does: with the link's key, only the stand-in is sent.
    passphrase = key ? await passphraseVerifier(typed, key) : typed;
  }

  const { status, body } = await post(`${url.origin}/api/secrets/${token}/reveal`, {
    passphrase
  });

  if (status === 401) {
    const left = body.attemptsLeft;
    throw new CliError(
      `${options.passphrase ? 'wrong passphrase' : 'this secret needs a passphrase: rerun with --passphrase'}. ` +
        `${left} attempt${left === 1 ? '' : 's'} left before it is destroyed.`,
      2
    );
  }
  if (status === 404) throw new CliError(body.error ?? 'this secret is gone', 3);
  if (status !== 200) throw new CliError(body.error ?? `the server answered ${status}`);

  let message = body.message;
  if (body.endToEnd) {
    if (!key) {
      throw new CliError(
        'the link has no key (the part after "#"), and the secret is now destroyed. Ask for a new link.'
      );
    }
    try {
      message = await decryptMessage(body.ciphertext, key);
    } catch {
      throw new CliError('the key in the link is wrong or incomplete, and the secret is now destroyed.');
    }
  }

  process.stdout.write(message);
  if (process.stdout.isTTY && !message.endsWith('\n')) process.stdout.write('\n');
  say('Revealed and destroyed: this link will not work again.');
}

/* ----------------------------------------------------------------- helpers */

async function post(url, body) {
  let response;
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body)
    });
  } catch (error) {
    throw new CliError(`cannot reach ${new URL(url).origin} (${error.cause?.code ?? error.message})`);
  }
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

async function getPassphrase({ confirm }) {
  const fromEnv = process.env.BAR_PASSPHRASE;
  if (fromEnv !== undefined) {
    if (!fromEnv.trim()) throw new CliError('BAR_PASSPHRASE is set but blank');
    return fromEnv;
  }
  if (!process.stdin.isTTY) {
    throw new CliError('standard input is not a terminal, so set BAR_PASSPHRASE instead');
  }

  const first = await promptHidden('Passphrase: ');
  if (first.trim().length < 4) throw new CliError('a passphrase must be at least 4 characters');
  if (confirm && (await promptHidden('Again: ')) !== first) {
    throw new CliError('the passphrases did not match');
  }
  return first;
}

/** Reads a line from the terminal without echoing it. */
function promptHidden(question) {
  return new Promise((resolve, reject) => {
    const { stdin } = process;
    let typed = '';
    process.stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    const finish = (error) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', onData);
      process.stderr.write('\n');
      if (error) reject(error);
      else resolve(typed);
    };

    const onData = (chunk) => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n') return finish();
        if (char === '\u0003') return finish(new CliError('cancelled', 130));
        if (char === '\u007f' || char === '\b') typed = typed.slice(0, -1);
        else typed += char;
      }
    };
    stdin.on('data', onData);
  });
}
