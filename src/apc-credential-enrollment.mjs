import { readSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { refuse } from './apc-credentials-cli.mjs';
import { rotationOperationPattern } from './apc-broker-vault.mjs';

const MAX_ORIGINAL_BYTES = 4096;
const RETRY_DELAYS_MS = [0, 25, 50, 100, 200, 400, 800, 1600];
const ENROLLMENT_REFUSALS = {
  broker_entry_absent: ['entry_absent', 'No entry in the bound vault has that reference.'],
  broker_field_invalid: ['broker_field_invalid', 'Select a field label of up to 64 letters, digits, spaces, dots, dashes or underscores.'],
  broker_field_reserved: ['broker_field_reserved', 'Select a field that can hold a protected key.'],
  broker_passkey_field_unreleasable: ['broker_passkey_field_unreleasable', 'Passkey key material stays in passkey custody.'],
  broker_read_only: ['vault_read_only', 'The vault is bound read-only.'],
  field_exists: ['field_exists', 'The entry already has that field.'],
  enrollment_conflict: ['enrollment_conflict', 'The operation conflicts with an enrollment already recorded in the vault.'],
  vault_unavailable: ['vault_locked', 'The current vault could not be read.'],
};

function readOriginal(frame) {
  let length = 0;
  while (length < frame.length) {
    let read;
    try { read = readSync(3, frame, length, frame.length - length, null); }
    catch { refuse('enrollment_frame_invalid', 'Supply the original on inherited FD 3 through EOF.'); }
    if (read === 0) break;
    length += read;
  }
  if (length === 0 || length > MAX_ORIGINAL_BYTES)
    refuse('enrollment_frame_invalid', 'The original must contain 1–4,096 bytes.');
  return frame.subarray(0, length);
}

async function commitEnrollment(vault, scope, frame) {
  const original = readOriginal(frame);
  for (const waitMs of RETRY_DELAYS_MS) {
    // A concurrent writer may have committed this operation or occupied the field.
    if (waitMs > 0) await delay(waitMs);
    try { return await vault.enrollOriginal({ ...scope, original }); }
    catch (error) {
      if (error?.message !== 'revision_conflict' && error?.code !== 'broker_write_locked') throw error;
    }
  }
  refuse('vault_busy', 'The vault changed during enrollment. Check enroll-status before retrying.');
}

export async function runEnrollment(action, args, { withVault, fieldOf, refIdOf, audit, reply }) {
  const badUsage = () => refuse('usage', 'Specify --ref, --field-label and --operation exactly once. See apc credentials --help.');
  const options = Object.create(null);
  for (let index = 0; index < args.length; index += 2) {
    const flag = args[index];
    const value = args[index + 1];
    if (!['--ref', '--field-label', '--operation'].includes(flag) || !value || value.startsWith('--')) badUsage();
    const name = flag.slice(2);
    if (Object.hasOwn(options, name)) badUsage();
    options[name] = value;
  }
  if (!options.ref || !options['field-label'] || !rotationOperationPattern.test(options.operation ?? '')) badUsage();
  const entryId = refIdOf(options.ref);
  const label = fieldOf(options);
  const operation = options.operation;
  const write = action === 'enroll';
  let checkBinding;
  const vault = await withVault({ write, watchBinding: check => { checkBinding = check; },
    bindingChanged: () => refuse('enrollment_conflict', 'The vault binding changed. Check enroll-status before retrying.') });
  const scope = { entryId, label, operation, checkBinding };
  const frame = write ? Buffer.alloc(MAX_ORIGINAL_BYTES + 1) : null;
  let enrolled;
  try {
    enrolled = write ? await commitEnrollment(vault, scope, frame) : await vault.enrollmentStatus(scope);
  } catch (error) {
    if (Object.hasOwn(ENROLLMENT_REFUSALS, error?.code)) refuse(...ENROLLMENT_REFUSALS[error.code]);
    throw error;
  } finally {
    frame?.fill(0);
  }
  const phase = enrolled ? 'enrolled' : 'absent';
  audit({ action, outcome: 'success', phase, ref: options.ref, fieldLabel: label, operation });
  return reply({ ok: true, phase, ref: options.ref, fieldLabel: label, operation,
    retry: enrolled ? 'replay_committed' : 'fresh_attempt' });
}
