// Copyright (c) 2026 Protocolis LLC
// SPDX-License-Identifier: BUSL-1.1
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { resolveApcSettingsPath } from './apc-paths.mjs';

export const termsVersion = '1.0';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

export function acceptancePath() {
  return path.join(path.dirname(resolveApcSettingsPath()), 'legal', 'terms-acceptance.json');
}

function matches(file, current) {
  try {
    const receipt = JSON.parse(readFileSync(file, 'utf8'));
    return receipt?.version === termsVersion && receipt.terms === current.terms
      && receipt.license === current.license && receipt.scope === current.scope
      && typeof receipt.engine === 'string' && /^[1-9]\d*\.\d+\.\d+$/u.test(receipt.engine)
      && ['terminal', 'environment', 'explicit-digest'].includes(receipt.method)
      && new Date(receipt.acceptedAt).toISOString() === receipt.acceptedAt;
  } catch {
    return false;
  }
}

function record(file, receipt) {
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file + '.' + randomUUID();
  try {
    writeFileSync(tmp, JSON.stringify(receipt) + '\n', { mode: 0o600, flag: 'wx' });
    renameSync(tmp, file);
  } finally {
    rmSync(tmp, { force: true });
  }
}

async function prompt(input, output, license, terms) {
  output.write(license + '\n' + terms + '\n');
  output.write('If acting for an organization, you confirm authority to bind it.\n'
    + 'Type yes to accept Protocolis CLI Terms ' + termsVersion + ', or press Enter to exit: ');
  const rl = createInterface({ input, output, terminal: true });
  try {
    for await (const answer of rl) return answer.trim().toLowerCase() === 'yes';
    return false;
  } finally {
    rl.close();
  }
}

function requiresAgreement(manifest) {
  if (manifest.version.startsWith('0.')) return false;
  if (!manifest.protocolisFirstPublished) return true;
  const change = new Date(manifest.protocolisFirstPublished);
  change.setUTCFullYear(change.getUTCFullYear() + 4);
  return !Number.isFinite(change.getTime()) || Date.now() < change.getTime();
}

// A local receipt avoids repeat prompts. It is not proof of identity or payment.
// A launcher must show the returned text and obtain an affirmative choice before
// sending back its digest. A pending choice is specific to the engine and settings
// location. A recorded choice survives upgrades with the same terms and license.
export async function checkCliTerms(argv, manifest, {
  input = process.stdin, output = process.stderr, stdout = process.stdout,
  accept = process.env.PROTOCOLIS_ACCEPT_TERMS, file = acceptancePath(),
} = {}) {
  const option = argv[0];
  const status = option === '--terms-status';
  const accepting = option === '--accept-terms';
  const display = option === '--terms' || option === '--license';
  if ((accepting && argv.length > 2) || ((display || status) && argv.length !== 1)) {
    output.write('Unexpected arguments for ' + option + '. No command ran.\n');
    return 2;
  }
  if (display) {
    stdout.write(readFileSync(path.join(import.meta.dirname, '..', option === '--terms' ? 'TERMS.md' : 'LICENSE'), 'utf8'));
    return 0;
  }
  // `apc desktop` only opens the desktop app, which reviews the terms in its own window before the engine runs.
  if (argv.length === 1 && ['--version', '--help', '-h', 'desktop'].includes(option)) return;
  // `apc mcp` runs nothing itself: every tool call is its own `apc`, which asks for the terms as any command does.
  if (option === 'mcp' && (argv.length === 1 || (argv.length === 2 && ['--help', '-h'].includes(argv[1])))) return;
  const active = requiresAgreement(manifest);
  if (!active && !status && !accepting) return;

  const license = readFileSync(new URL('../LICENSE', import.meta.url), 'utf8');
  const terms = readFileSync(new URL('../TERMS.md', import.meta.url), 'utf8');
  if (!terms.includes('Version ' + termsVersion + ' • Protocolis LLC') || !license.startsWith('Business Source License 1.1\n')) {
    throw Error('Missing or mismatched Protocolis CLI terms. Check the release files.');
  }
  const current = { version: termsVersion, terms: hash(terms), license: hash(license), scope: hash(path.resolve(file)) };
  const digest = hash(JSON.stringify({ ...current, engine: manifest.version }));
  const required = active && !matches(file, current);
  if (status) {
    stdout.write(JSON.stringify({ version: termsVersion, engine: manifest.version, required, terms, license, digest }) + '\n');
    return 0;
  }
  const explicit = accepting && argv.length === 2;
  if (explicit && argv[1] !== digest) {
    output.write('Terms fingerprint mismatch. Review the current text before accepting.\n');
    return 2;
  }
  if (!required) return accepting ? 0 : undefined;
  let method = explicit ? 'explicit-digest' : 'environment';
  if (!explicit && accept !== termsVersion) {
    if (!input.isTTY || !output.isTTY || argv.includes('-') || accept !== undefined) {
      output.write('Read apc --terms and apc --license. An authorized person who agrees can set PROTOCOLIS_ACCEPT_TERMS='
        + termsVersion + ' or run apc --accept-terms interactively. No command ran.\n');
      return 2;
    }
    if (!await prompt(input, output, license, terms)) {
      output.write('Terms declined. No command ran.\n');
      return 2;
    }
    method = 'terminal';
  }
  record(file, { ...current, engine: manifest.version, acceptedAt: new Date().toISOString(), method });
  if (accepting) return 0;
}
