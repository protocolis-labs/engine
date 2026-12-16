// Linux terminal rotations use the same binding and terminal release policy as credentials fill.
import { createHash } from 'node:crypto';
import { ApCBrokerVaultError } from './apc-broker-vault.mjs';
import { releaseModeGate, terminalReleaseGate, refuse } from './apc-credentials-cli.mjs';
import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { isPasskeyKeyField } from './apc-passkey-custody.mjs';
import { runRotationChild } from './apc-credential-rotation-fds.mjs';
import { changePhase, conflict, decodeField, decodeFrame, formats, opPattern, readOperations, stageRow,
  stateOf, transitionInvalid, unseal, wireFrame } from './apc-credential-rotation-state.mjs';

const badUsage = () => refuse('usage', 'See apc credentials --help for the rotation arguments.');
function parseRotation(verb, args) {
  const hasChild = verb === 'stage' || verb === 'reopen';
  const flags = new Set(['ref', 'operation', 'field-label']);
  if (hasChild) flags.add('timeout');
  if (verb === 'stage') flags.add('encoding');
  const split = args.indexOf('--');
  const flagsEnd = split < 0 ? args.length : split;
  const command = split < 0 ? null : args.slice(split + 1);
  if (hasChild ? !command?.[0] : command !== null) badUsage();
  const options = Object.create(null);
  for (let i = 0; i < flagsEnd; i += 2) {
    const name = args[i].slice(2);
    const value = args[i + 1];
    if (!args[i].startsWith('--') || !flags.has(name) || Object.hasOwn(options, name)
      || i + 1 >= flagsEnd || !value || value.startsWith('--')) badUsage();
    options[name] = value;
  }
  if (!options.ref) badUsage();
  if ((verb !== 'status' || options.operation !== undefined) && !opPattern.test(options.operation ?? '')) badUsage();
  if (options.encoding !== undefined && !formats.includes(options.encoding)) badUsage();
  return {options, command};
}

function requireKeyLabel(field) {
  if (isPasskeyKeyField(field)) refuse('broker_passkey_field_unreleasable', 'Passkey key material stays in passkey custody.');
  if (/^(?:title|username|url|notes)$/iu.test(field.trim()) || /^kp2a_url/iu.test(field.trim()))
    refuse('broker_field_reserved', 'A descriptive field cannot hold a rotated root.');
}

function requireKeyField(entry, field) {
  const descriptor = entry.fields.find(item => item.label === field);
  if (!descriptor) refuse('field_absent', 'The entry has no field with that label.');
  if (!descriptor.protected) refuse('rotation_field_invalid', 'Select a protected key field.');
}

export async function runRotation(action, args, context) {
  try {
    return await executeRotation(action, args, context);
  } catch (error) {
    if (error instanceof ApCBrokerVaultError && ['rotation_conflict', 'rotation_field_invalid'].includes(error.code)) {
      refuse(error.code, error.message);
    }
    throw error;
  }
}

async function executeRotation(action, args, {withVault, brokerSettings, fieldOf, refIdOf, entryOf, timeoutOf,
  requireRelease, audit, reply, now, setAuditScope}) {
  const verb = action.slice('rotation-'.length);
  const {options, command} = parseRotation(verb, args);
  const entryId = refIdOf(options.ref);
  const field = fieldOf(options);
  const id = options.operation;
  const operationScopeDigest = 'sha256:' + createHash('sha256')
    .update(JSON.stringify(['apc.rotation.scope.v1', entryId, field, id ?? null])).digest('hex');
  setAuditScope({operationScopeDigest, operation:id});
  const timeoutMs = timeoutOf(options);
  if (process.platform !== 'linux') refuse('target_unsupported', 'This rotation transport requires Linux.');
  const status = verb === 'status';
  if (!status) requireRelease(releaseModeGate(await brokerSettings()));
  const writesVault = !status && verb !== 'reopen';
  let checkBinding;
  const vault = await withVault({write:writesVault, watchBinding:check => { checkBinding = check; }});
  if (writesVault && vault.readOnly) refuse('vault_read_only', 'The vault is bound read-only.');
  const authorize = async () => {
    const settings = await brokerSettings();
    requireRelease(releaseModeGate(settings));
    const refreshed = await vault.refresh({requireReadable:true});
    checkBinding?.();
    if (refreshed.unreadable) refuse('vault_locked', 'The current vault could not be read.');
    const entry = entryOf(vault, options.ref);
    requireRelease(terminalReleaseGate(settings, entry));
    requireKeyLabel(field);
    const {record, revision} = vault.rotationRecord(entryId, field);
    const rows = readOperations(record);
    const latest = rows.at(-1);
    if (latest?.phase === 'staged' || latest?.phase === 'promoted') {
      const state = await vault.rotationStatus(entryId, field, latest.id);
      if (state.blocked) refuse('rotation_conflict', state.recovery, {reason:state.blocked});
    }
    requireKeyField(entry, field);
    return {rows, revision};
  };
  const finish = async state => {
    const result = {ok:true, ...state};
    audit({action, outcome:'success', phase:result.phase, scopeDigest:result.versions.current?.scopeDigest ?? null,
      ...(result.blocked ? {blocked:result.blocked} : {})});
    return reply(result);
  };
  if (status) {
    const entry = entryOf(vault, options.ref);
    requireKeyLabel(field);
    const state = await vault.rotationStatus(entryId, field, id);
    if (state.phase === 'absent') requireKeyField(entry, field);
    return finish(state);
  }
  const {rows, revision} = await authorize();
  const last = rows.at(-1);
  const row = rows.find(r => r.id === id);
  const encoding = verb === 'stage' ? options.encoding ?? 'base64url' : row?.encoding;
  if (verb === 'stage') {
    if (row && row.encoding !== encoding) conflict();
    if (row && row.phase !== 'staged') transitionInvalid();
    if (!row && (last?.phase === 'staged' || last?.phase === 'promoted')) conflict();
  } else {
    if (!row) transitionInvalid();
    const repeated = {complete:'promoted', reverse:'reversed', retire:'retired'}[verb];
    if (repeated === row.phase) return finish(stateOf(row));
    if (row !== last || !['staged', 'promoted'].includes(row.phase)) transitionInvalid();
    if ((verb === 'complete' && row.phase !== 'staged') || (verb === 'retire' && row.phase !== 'promoted')) transitionInvalid();
  }

  const check = async () => {
    if ((await authorize()).revision !== revision) conflict();
  };
  const readCurrent = () => decodeField(releaseBrokerValue(vault, entryId, field), encoding);
  const save = async replacement => {
    try {
      await vault.saveRotation({entryId, label:field, revision, record:JSON.stringify(rows), replacement});
    } catch (error) {
      if (error?.message === 'revision_conflict') conflict();
      if (error?.code === 'vault_fenced') throw error;
      if (['broker_write_locked', 'broker_write_contended'].includes(error?.code))
        refuse('rotation_conflict', 'The vault is busy. Retry the same operation after the write lock clears.', {reason:error.code});
      if (error?.code === 'broker_site_locked') refuse('broker_site_locked', 'This credential is locked to its saved site.');
      if (error?.code === 'broker_read_only') refuse('vault_read_only', 'The vault is bound read-only.');
      refuse('internal_error', 'The vault write could not be confirmed. Check rotation-status.');
    }
  };

  // Validate the source before a child can run. Check it and the live policy again at handoff.
  const current = readCurrent();
  try {
    if (verb === 'stage' && row) {
      unseal(current, entryId, field, row).fill(0);
      return finish(stateOf(row));
    }
    if (command) {
      const frame = await runRotationChild(verb, command, timeoutMs, async () => {
        await check();
        const fresh = readCurrent();
        try {
          if (!current.equals(fresh)) conflict();
          if (verb === 'stage') return [wireFrame(fresh, encoding)];
          const other = unseal(fresh, entryId, field, row);
          try {
            const pair = row.phase === 'promoted' ? [other, fresh] : [fresh, other];
            return pair.map(bytes => wireFrame(bytes, encoding));
          } finally { other.fill(0); }
        } finally { fresh.fill(0); }
      });
      if (verb === 'reopen') return finish(stateOf(row));
      let replacement;
      try {
        replacement = decodeFrame(frame, encoding);
        await check();
        const staged = stageRow({entryId, label:field, id, encoding, timestamp:new Date(now()).toISOString(),
          previous:last, current, replacement});
        rows.push(staged);
        await save();
        return finish(stateOf(staged));
      } finally { frame.fill(0); replacement?.fill(0); }
    }
    await check();
    await save(changePhase(verb, row, current, entryId, field));
    return finish(stateOf(row));
  } finally { current.fill(0); }
}
