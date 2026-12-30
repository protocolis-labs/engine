// Agent-facing password import. The agent supplies a path; this module reads it inside the owner,
// shows only a masked summary, and leaves the write behind the Relay approval held by privateBroker.
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { IMPORT_FILE_LIMIT, IMPORT_REFUSALS, entryOf, planOf } from './apc-vault-import.mjs';
import { readImport, siteOf } from './pure/import-read.mjs';

const fail = code => { const refusal = IMPORT_REFUSALS[code]; throw Object.assign(new Error(refusal?.error ?? 'The import file could not be read. Nothing was saved.'), { code, status: refusal?.status ?? 400 }); };
const sha = (...parts) => parts.reduce((hash, part) => hash.update(String(part)).update('\n'), createHash('sha256')).digest('hex');
const fold = text => `${text ?? ''}`.normalize('NFC').trim().toLowerCase();
const safeText = value => `${value ?? ''}`.replace(/[\u0000-\u001f\u007f\u2028\u2029]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, 128);
const maskUser = value => {
  const user = safeText(value);
  if (!user) return '';
  const at = user.indexOf('@');
  return at > 0 ? `${user.slice(0, 1)}***@${user.slice(at + 1, 256)}` : `${user.slice(0, 1)}***`;
};
const canonicalSite = value => {
  if (typeof value !== 'string' || !value.trim()) return null;
  const site = siteOf(value.trim());
  return site ?? (/^https?:\/\/[^\s/]+(?::\d+)?$/iu.test(value.trim()) ? value.trim().replace(/\/$/u, '') : null);
};

function selectionOf(selection) {
  if (selection === undefined) return null;
  if (!selection || typeof selection !== 'object' || Array.isArray(selection)) fail('import_mapping_invalid');
  const keys = Object.keys(selection);
  if (keys.some(key => !['sites', 'users'].includes(key))) fail('import_mapping_invalid');
  const sites = selection.sites === undefined ? null : selection.sites;
  const users = selection.users === undefined ? null : selection.users;
  if ((sites !== null && (!Array.isArray(sites) || sites.length < 1 || sites.length > 64))
    || (users !== null && (!Array.isArray(users) || users.length < 1 || users.length > 64))) fail('import_mapping_invalid');
  const normalizedSites = sites === null ? null : [...new Set(sites.map(canonicalSite).filter(Boolean))];
  const normalizedUsers = users === null ? null : [...new Set(users.filter(value => typeof value === 'string' && value.trim()).map(fold))];
  if ((sites !== null && normalizedSites.length !== sites.length) || (users !== null && normalizedUsers.length !== users.length)) fail('import_mapping_invalid');
  if (normalizedSites?.length === 0 || normalizedUsers?.length === 0 || (normalizedSites === null && normalizedUsers === null)) return null;
  return { ...(normalizedSites ? { sites: normalizedSites } : {}), ...(normalizedUsers ? { users: normalizedUsers } : {}) };
}

function selected(item, selection) {
  if (!selection) return true;
  if (selection.sites && ![item.site, ...(item.sites ?? [])].some(site => selection.sites.includes(site))) return false;
  if (selection.users && !selection.users.includes(fold(item.user))) return false;
  return true;
}

function safeList(list) {
  return list.map(item => ({ ...item, ...(Object.hasOwn(item, 'user') ? { user: maskUser(item.user) } : {}) }));
}

function displayFor(read, plan, port, name, selection) {
  const items = read.items.filter(item => selected(item, selection));
  const allSites = [...new Set(items.flatMap(item => [item.site, ...(item.sites ?? [])]).filter(Boolean))].map(safeText);
  const existing = [];
  for (const held of port.held ?? []) {
    if (held.kind !== 'login' || held.agentOrigin === true) continue;
    const heldSites = [held.site, ...(held.sites ?? [])].filter(Boolean);
    const matched = heldSites.filter(site => allSites.includes(safeText(site)));
    if (matched.length) existing.push({ title: safeText(held.title), sites: matched.map(safeText) });
  }
  const lists = Object.fromEntries(Object.entries(plan.lists).map(([key, value]) => [key, safeList(value)]));
  return { file: safeText(path.basename(name)), counts: plan.counts, sites: allSites.slice(0, 64), siteTotal: allSites.length,
    siteMore: Math.max(0, allSites.length - 64), existing, lists };
}

function readAgentFile(fileName) {
  if (typeof fileName !== 'string' || !fileName.trim() || fileName.length > 4096) fail('import_not_recognised');
  const resolved = path.resolve(fileName);
  let stat;
  try { stat = lstatSync(resolved); } catch { fail('import_not_recognised'); }
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1
    || (typeof process.getuid === 'function' && stat.uid !== process.getuid())) fail('import_not_recognised');
  if (stat.size > IMPORT_FILE_LIMIT) fail('import_too_large');
  let fd = null;
  try {
    const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
    fd = openSync(resolved, flags);
    stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || (typeof process.getuid === 'function' && stat.uid !== process.getuid())) fail('import_not_recognised');
    if (stat.size > IMPORT_FILE_LIMIT) fail('import_too_large');
    const bytes = new Uint8Array(readFileSync(fd));
    if (bytes.byteLength > IMPORT_FILE_LIMIT) { bytes.fill(0); fail('import_too_large'); }
    return { resolved, name: path.basename(resolved), bytes };
  } catch (error) {
    if (error?.code === 'import_too_large' || error?.code === 'import_not_recognised') throw error;
    fail('import_not_recognised');
  } finally { if (fd !== null) try { closeSync(fd); } catch { /* closed */ } }
}

function planId({ resolved, name, bytes, mapping, selection, rev, sorting }) {
  return sha('apc-agent-import.v1', resolved, name, createHash('sha256').update(bytes).digest('hex'), JSON.stringify(mapping ?? null), JSON.stringify(selection ?? null), rev, sorting).slice(0, 64);
}

export async function runAgentVaultImport({ vault, privateBroker, input, write = false } = {}) {
  if (!vault?.isOpen || vault.readOnly === true) return { ok: false, code: 'broker_locked', error: 'The broker vault is locked or read-only. Nothing was saved.' };
  if (!input || typeof input !== 'object' || Array.isArray(input) || typeof input.path !== 'string'
    || (write && (typeof input.planId !== 'string' || !/^[a-f0-9]{64}$/u.test(input.planId)))) return { ok: false, code: 'invalid_request', error: 'Invalid password import request. Nothing was saved.' };
  let selection = null;
  let file = null;
  let writeStarted = false;
  try {
    selection = selectionOf(input.select);
    file = readAgentFile(input.path);
    const read = readImport({ name: file.name, bytes: file.bytes, mapping: input.mapping });
    if (read.refused) fail(read.refused);
    if (read.columns) {
      if (write) fail('import_plan_changed');
      return { ok: true, source: 'columns', columns: read.columns, notice: 'This file holds your passwords in plain text. Delete it after the import.' };
    }
    const build = port => {
      const chosen = { ...read, items: read.items.filter(item => selected(item, selection)) };
      const plan = planOf(chosen, port);
      const id = planId({ resolved: file.resolved, name: file.name, bytes: file.bytes, mapping: input.mapping, selection, rev: port.rev, sorting: plan.sorting });
      return { plan, planId: id, reply: { ok: true, source: read.source, counted: read.counted, planId: id,
        counts: plan.counts, lists: Object.fromEntries(Object.entries(plan.lists).map(([key, value]) => [key, safeList(value)])), left: read.left,
        notice: 'This file holds your passwords in plain text. Delete it after the import.',
        approval: displayFor(read, plan, port, file.name, selection) } };
    };
    if (vault.revisionChanged?.() === true) return { ok: false, code: 'vault_changed', error: 'The vault changed. Plan the import again. Nothing was saved.' };
    if (!write) return vault.agentImport({ build, entryOf, write: false });
    const planned = vault.agentImport({ build, entryOf, planId: input.planId, write: false });
    if (!planned?.ok) { privateBroker?.cancelImportApproval?.(input.planId); return planned; }
    const requested = privateBroker?.importApproval?.({ planId: input.planId, display: planned.approval });
    if (!requested || typeof requested !== 'object') return { ok: false, code: 'broker_import_approval_required', error: 'Waiting for your approval in Protocolis. Nothing was saved.' };
    if (!requested.approved) return requested;
    const bypassed = requested.bypass === true;
    if (vault.revisionChanged?.() === true) { privateBroker?.cancelImportApproval?.(input.planId); return { ok: false, code: 'vault_changed', error: 'The vault changed. Plan the import again. Nothing was saved.' }; }
    const current = vault.agentImport({ build, entryOf, planId: input.planId, write: false });
    if (!current?.ok) { privateBroker?.cancelImportApproval?.(input.planId); return current; }
    const consumed = bypassed || privateBroker?.consumeImportApproval?.(input.planId) === true;
    if (!consumed) return { ok: false, code: 'broker_import_approval_required', error: 'This import approval expired or was already used. Nothing was saved.' };
    writeStarted = true;
    const done = vault.agentImport({ build, entryOf, planId: input.planId, write: true });
    if (done?.ok !== true) return done;
    if (done.write === true) {
      try { await vault.save(); }
      catch {
        done.rollback?.();
        return { ok: false, code: 'broker_vault_save_failed', error: 'The import could not be saved. Do not send it again; inspect the vault in Protocolis.' };
      }
    }
    return { ...done.reply, notice: 'This file holds your passwords in plain text. Delete it after the import.' };
  } catch (error) {
    if (error?.code && IMPORT_REFUSALS[error.code]) return { ok: false, code: error.code, error: IMPORT_REFUSALS[error.code].error };
    if (error?.code === 'import_plan_changed') return { ok: false, code: error.code, error: IMPORT_REFUSALS.import_plan_changed.error };
    if (writeStarted) return { ok: false, code: 'broker_import_failed', error: 'The import could not be written. Nothing was saved.' };
    return { ok: false, code: 'import_not_recognised', error: IMPORT_REFUSALS.import_not_recognised.error };
  } finally { file?.bytes?.fill(0); }
}
