// REQUEST33: the agent's `request` op. A pair runs in the coordinator on an authenticated session; this front door lists a
// page's operations, starts a pair and reads its state. It holds no approval: a write waits for a person at the Relay
// tab, and nothing in this reply can stand in for them. It touches no page, so it never wakes the warm owner.
import { createHash, randomUUID } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { defaultCoordinatorSocketPath, requestCoordinator, sessionResultSpoolDirectory } from './job-coordinator.mjs';
import { requestContract } from './pure/request-contract.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const KEYS = new Set(['op', 'session', 'page', 'write', 'read', 'arguments', 'expect', 'form', 'waitMs', 'acceptStatus', 'attempt', 'socket']);
const TIMEOUT_MS = 180_000; // One page's compile.

const refused = (code, message) => ({ ok: false, code, message });

function splitArguments(argumentsValue, operation) {
  return Object.fromEntries(operation.argumentNames.filter(name => Object.hasOwn(argumentsValue, name)).map(name => [name, argumentsValue[name]]));
}
/** A finished operation's receipt rests in the coordinator's private spool. Read it there, or not at all. */
function spooledReceipt(report, socketPath) {
  const receipt = report?.resultReceipt;
  if (!receipt || receipt.schema !== 'apc-private-session-result-receipt.v1') return null;
  const directory = sessionResultSpoolDirectory(socketPath);
  const file = path.resolve(receipt.path ?? '');
  if (path.dirname(file) !== directory || path.basename(file) !== `${report.sessionHandle}-${report.operationId}.json`) return null;
  try {
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (stat.mode & 0o777) !== 0o600) return null;
    const bytes = readFileSync(file);
    return createHash('sha256').update(bytes).digest('hex') === receipt.resultSha256 ? JSON.parse(bytes.toString('utf8')) : null;
  } catch { return null; }
}
function say(result, socketPath = defaultCoordinatorSocketPath()) {
  const action = result?.sourceAction ?? null;
  const receipt = result?.result ?? spooledReceipt(result, socketPath) ?? (action?.schema === 'apc-source-action-receipt.v1' ? action : null);
  const request = receipt?.request ?? action?.request ?? null;
  return { ok: true, attempt: result?.operationId ?? null, status: action?.status ?? result?.status ?? null,
    dispatched: action?.dispatched ?? result?.dispatched ?? null,
    ...(action?.status === 'approval_required' ? {
      approval: { channel: 'relay', expiresMs: action.approval?.expiresMs ?? null },
      message: 'Nothing was sent. A person must approve this write in the Relay tab (apc relay).',
    } : {}),
    ...(request ? { settlement: request.settlement, heldBefore: request.heldBefore, waitedMs: request.waitedMs, form: request.form, formDeclaredBy: request.formDeclaredBy } : {}) };
}

export async function runAgentRequest(command, { request = requestCoordinator } = {}) {
  for (const key of Object.keys(command)) if (!KEYS.has(key)) return refused('usage_error', `request does not take ${key}`);
  if (typeof command.session !== 'string' || !UUID.test(command.session)) return refused('usage_error', 'request needs session: the handle from apc session open');
  const socket = typeof command.socket === 'string' ? { socketPath: command.socket } : {};
  const call = (name, payload) => request({ ...socket, command: name, payload, timeoutMs: TIMEOUT_MS });
  if (command.attempt !== undefined && command.write === undefined) {
    if (!UUID.test(command.attempt)) return refused('usage_error', 'attempt is a UUID');
    return say(await call('session.source-action.status', { flowId: command.session, operationId: command.attempt }), socket.socketPath);
  }
  if (command.page !== undefined && typeof command.page !== 'string') return refused('usage_error', 'page is a URL of the session origin');
  const catalog = await call('session.request.catalog', { flowId: command.session, ...(command.page ? { url: command.page } : {}) });
  if (command.write === undefined) return { ok: true, operations: catalog.operations.map(operation => ({ ...operation, urlTemplate: null })), pairings: catalog.pairings ?? [] };
  const find = token => catalog.operations.find(item => item.token === token && item.status === 'mapped');
  const write = find(command.write);
  // PROBE33: no read named: the probe's leader, if this write has one. The before-read runs at start; the write waits for a person in the Relay tab.
  const leader = command.read === undefined ? (catalog.pairings ?? []).find(item => item.write === command.write && item.leader) ?? null : null;
  if (command.read === undefined && !leader) return refused('request_read_unpaired', 'no read is established for this write: name one');
  const read = find(leader?.readback ?? command.read);
  if (!write || !read) return refused('request_token_unknown', 'write and read must be mapped tokens of this page');
  const built = requestContract({ form: command.form ?? null, formDeclaredBy: command.form === 'read_write_read' ? 'agent' : null, expect: command.expect, ...(command.waitMs === undefined ? {} : { waitMs: command.waitMs }), ...(leader ? { readChosenBy: 'probe' } : {}) });
  if (!built.ok) return refused(built.reason, 'expect is a record of readback fields and the values they must hold');
  const argumentsValue = command.arguments ?? {};
  const operationId = command.attempt ?? randomUUID();
  const started = await call('session.source-action.start', {
    flowId: command.session, operationId, writeOperationId: write.token, readOperationId: read.token,
    writeArguments: splitArguments(argumentsValue, write), readArguments: splitArguments(argumentsValue, read),
    acceptedReadStatuses: command.acceptStatus ?? [200], requestContract: built.contract, policyEligible: command.form === undefined,
    ...(command.page ? { entryUrl: command.page } : {}),
  });
  return { ...say(started, socket.socketPath), ...(leader ? { read: read.token, readChosenBy: 'probe', relation: leader.relation } : {}) };
}
