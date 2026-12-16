import { lstatSync } from 'node:fs';
import { loadBinding } from './apc-broker-binding.mjs';
import { isHosted } from './apc-hosted.mjs';
import { FENCE_GUIDANCE, FENCE_LIMIT, acquireVaultFence, fenceOperationPattern, readVaultFenceTokenDigest,
  removeVaultFence, vaultFenceStatus, vaultFenceTarget, waitForVaultSettle } from './apc-vault-fence.mjs';

export const USAGE_FENCE = `
  apc credentials fence acquire --operation ID --ttl-minutes N
  apc credentials fence status
  apc credentials fence release --operation ID [--fence-token-fd 4]
  apc credentials fence break --operation ID --reason 'PUBLIC REASON'
  apc credentials vault-settle --quiet-seconds S --timeout-seconds T

Acquire lasts 1–120 minutes and writes a 32-byte token only to inherited FD 3.
Release and credential writes using --fence-token-fd 4 read the raw token on FD 4 through EOF.
Break is interactive recovery for a lost token. It requires the matching operation and
records the public reason in the credential audit. ${FENCE_GUIDANCE}
${FENCE_LIMIT}
Vault-settle samples the encrypted file every second, restarting the timer after a change.
`;

const fenceVerbs = {
  acquire: ['operation', 'ttl-minutes'],
  status: [],
  release: ['operation', 'fence-token-fd'],
  break: ['operation', 'reason'],
};

function optionsOf(args, flags, parse, refuse) {
  const { options, positionals, command } = parse(args, flags, { repeatable: flags });
  if (command || positionals.length || Object.values(options).some(values => values.length !== 1))
    refuse('usage', 'Supply the listed options exactly once. See apc credentials --help.');
  return Object.fromEntries(Object.entries(options).map(([key, [value]]) => [key, value]));
}

function secondsOf(value, refuse) {
  const seconds = Number(value);
  if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/u.test(value ?? '') || !(seconds > 0) || seconds * 1000 > Number.MAX_SAFE_INTEGER)
    refuse('usage', 'Supply positive quiet and timeout intervals in seconds.');
  return seconds;
}

export async function runVaultFenceCommand(action, args, { reply, audit, parse, refuse }) {
  if (isHosted()) refuse('hosted_refused', 'A hosted copy has no vault.');
  const settle = action === 'vault-settle';
  const verb = settle ? null : args[0];
  if (!settle && !Object.hasOwn(fenceVerbs, verb)) refuse('usage', 'Use fence acquire, status, release or break.');
  const options = settle ? optionsOf(args, ['quiet-seconds', 'timeout-seconds'], parse, refuse)
    : optionsOf(args.slice(1), fenceVerbs[verb], parse, refuse);
  const operation = options.operation;
  if (verb && verb !== 'status' && !fenceOperationPattern.test(operation ?? ''))
    refuse('usage', 'Specify an operation ID of up to 128 letters, digits, dots, dashes, underscores or colons.');
  const boundPath = loadBinding().vaultPath;
  if (!boundPath) refuse('vault_not_bound', 'Bind a vault in apc broker first.');
  const target = vaultFenceTarget(boundPath);
  const checkBinding = () => {
    if (loadBinding().vaultPath !== boundPath || vaultFenceTarget(boundPath) !== target)
      refuse('vault_binding_changed', 'The vault binding changed. Check the current binding before retrying.');
  };
  try {
    if (settle) {
      const quiet = secondsOf(options['quiet-seconds'], refuse), timeout = secondsOf(options['timeout-seconds'], refuse);
      if (quiet > timeout) refuse('usage', 'The timeout must allow the full quiet interval.');
      const vault = await waitForVaultSettle(target, quiet, timeout);
      checkBinding();
      return reply({ ok: true, sha256: vault.sha256, vault });
    }
    if (verb === 'status') return reply({ ok: true, ...vaultFenceStatus(target) });
    if (verb === 'acquire') {
      const ttl = Number(options['ttl-minutes']);
      if (!/^\d{1,3}$/u.test(options['ttl-minutes'] ?? '') || ttl < 1 || ttl > 120)
        refuse('usage', 'Specify --ttl-minutes from 1 to 120.');
      if (lstatSync(boundPath, { throwIfNoEntry: false })?.isSymbolicLink())
        refuse('vault_symlink', 'Bind the real vault file before acquiring a fence.');
      await acquireVaultFence(target, operation, ttl, checkBinding);
      return reply({ ok: true, operation, holderPid: process.pid });
    }
    if (verb === 'release') {
      if (options['fence-token-fd'] !== undefined && options['fence-token-fd'] !== '4')
        refuse('usage', '--fence-token-fd must be 4.');
      const tokenDigest = readVaultFenceTokenDigest();
      removeVaultFence(target, operation, { tokenDigest, checkBinding });
    } else {
      const reason = options.reason?.trim();
      if (!reason || reason.length > 512 || /[\u0000-\u001f\u007f]/u.test(reason))
        refuse('usage', 'Supply a public reason for lost-token recovery.');
      if (!process.stdin.isTTY) refuse('fence_break_tty_required', 'Lost-token recovery requires an interactive terminal.');
      removeVaultFence(target, operation, { checkBinding,
        auditBreak: () => audit({ action: 'fence', verb: 'break', operation, reason, outcome: 'authorized' }, { required: true }) });
    }
    return reply({ ok: true, operation, present: false });
  } catch (error) {
    if (error.code === 'vault_fenced') {
      let status;
      try { status = vaultFenceStatus(target); } catch { /* keep the refusal if the vault is unavailable */ }
      refuse(error.code, error.message, status);
    }
    if (error.code && error.status) refuse(error.code, error.message);
    throw error;
  }
}
