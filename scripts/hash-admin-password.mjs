import { openSync, closeSync, writeSync, fsyncSync } from 'node:fs';
import path from 'node:path';
import { randomBytes, scryptSync } from 'node:crypto';

function readHiddenPassword() {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    throw new Error('Run this command in an interactive terminal so the password can be entered without echo.');
  }
  process.stdout.write('New FX1 administrator password (16+ characters): ');
  process.stdin.setRawMode(true);
  process.stdin.resume();
  return new Promise((resolve, reject) => {
    let value = '';
    const onData = (chunk) => {
      for (const character of chunk.toString('utf8')) {
        if (character === '\u0003') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdout.write('\n');
          reject(new Error('Password entry cancelled.'));
          return;
        }
        if (character === '\r' || character === '\n') {
          process.stdin.setRawMode(false);
          process.stdin.pause();
          process.stdin.off('data', onData);
          process.stdout.write('\n');
          resolve(value);
          return;
        }
        if (character === '\u007f' || character === '\b') value = value.slice(0, -1);
        else if (character >= ' ') value += character;
      }
    };
    process.stdin.on('data', onData);
  });
}

function createPasswordHash(password) {
  if (Buffer.byteLength(password, 'utf8') < 16) {
    throw new Error('Password must contain at least 16 bytes.');
  }
  const n = 16_384;
  const r = 8;
  const p = 1;
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, 64, { N: n, r, p, maxmem: 64 * 1024 * 1024 });
  return `scrypt$${n}$${r}$${p}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

async function main() {
  const outIndex = process.argv.indexOf('--out');
  const outValue = outIndex >= 0 ? process.argv[outIndex + 1] : undefined;
  if (!outValue || process.argv.length !== outIndex + 2) {
    throw new Error('Usage: pnpm auth:hash-password -- --out <new-secret-file-path>');
  }
  const password = await readHiddenPassword();
  const verifier = createPasswordHash(password);
  const outputPath = path.resolve(outValue);
  const descriptor = openSync(outputPath, 'wx', 0o600);
  try {
    writeSync(descriptor, `FX1_ADMIN_PASSWORD_HASH=${verifier}\n`, undefined, 'utf8');
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  process.stdout.write(`Password verifier written to ${outputPath}. Protect this file as a secret.\n`);
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : 'Password hash generation failed.'}\n`);
  process.exitCode = 1;
});
