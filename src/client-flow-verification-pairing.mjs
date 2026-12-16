import { createHash } from 'node:crypto';
import { types } from 'node:util';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileStructuredClientFlowOperationSelection,
  validateAuthenticatedClientFlowOperationCatalog,
} from './client-flow-operation-catalog.mjs';
import {
  captureStructuredOperationSelection,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';
import { materializeStructuredClientFlowOperationSelection } from './structured-client-flow-materialization.mjs';
import { probeCheckedPair } from './client-flow-identity-slot-probe.mjs';
import { addressKeepsDepth, materializedIdentitiesAgree, materializedRelation } from './pure/identity-slot-probe.mjs';

const SELECTION_SCHEMA = 'apc-structured-client-flow-pair-selection.v1';
const SELECTION_DOMAIN = 'APC-STRUCTURED-CLIENT-FLOW-PAIR-SELECTION-V1';
const MOTIF_SCHEMA = 'apc-client-flow-reversible-lifecycle-motif-set.v1';
const ROLES = ['write', 'readback'];
const OPTIONS = ['forgeInput', 'operationCatalog', 'selectedOperations', 'arguments', 'trustedKeyIds', 'nowMs'];
const TOKEN = /^apc-operation:[a-f0-9]{64}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MUTATIONS = ['POST', 'PUT', 'PATCH', 'DELETE'];
const encode = value => canonicalJson(value, { maxDepth: 256, maxNodes: 2_000_000, maxBytes: 64 * 1024 * 1024 });
const clone = value => JSON.parse(encode(value));
const same = (left, right) => encode(left) === encode(right);
const digest = (domain, value) => createHash('sha256').update(`${domain}\0${encode(value)}`).digest('hex');
const union = arrays => [...new Set(arrays.flat())].sort();

export class ClientFlowVerificationPairingError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ClientFlowVerificationPairingError';
    this.code = code;
  }
}
function fail(code, message) { throw new ClientFlowVerificationPairingError(code, message); }
function guarded(code, action) {
  try { return action(); } catch (error) {
    if (error instanceof ClientFlowVerificationPairingError) throw error;
    fail(error.code ?? code, error.message);
  }
}
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}
function inert(value, code) {
  try { return clone(value); } catch { fail(code, 'record must be inert canonical JSON'); }
}
function keys(value, expected) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && same(Object.keys(value).sort(), [...expected].sort());
}
function options(input, allowed = OPTIONS) {
  const top = snapshotStructuredOperationOptions(input, allowed);
  // Never let a downstream validator fall back to its ambient clock.
  if (!Number.isSafeInteger(top.nowMs) || top.nowMs < 0) {
    fail('client_flow_pair_selection_contract_invalid', 'an explicit nonnegative nowMs is required');
  }
  return top;
}

// Private copies from client-flow-operation-catalog.mjs keep its exact public
// source, role and authority shapes without widening that module's exports.
function authority() {
  return {
    dispatchAuthority: false, capabilityAuthority: false, promotionAuthority: false,
    warmInstallationAuthority: false, lifecycleAuthority: false,
  };
}
function structuredSelectionSource(checked) {
  return {
    catalogSha256: checked.catalog.catalogSha256,
    candidateSha256: checked.catalog.source.candidateSha256,
    candidateSourceSha256: checked.catalog.source.candidateSourceSha256,
    applicationOrigin: checked.catalog.source.applicationOrigin,
    accountBindingSha256: checked.catalog.source.accountBindingSha256,
    sessionBindingSha256: checked.catalog.source.sessionBindingSha256,
    witnessSha256: checked.catalog.source.witnessSha256,
    revalidationReceiptSha256: checked.catalog.source.revalidationReceiptSha256,
    forgeInputId: checked.forgeInput.body.inputId,
    catalogSignerKeyId: checked.catalog.source.catalogSignerKeyId,
    catalogExpiresAtMs: checked.catalog.source.expiresAtMs,
    forgeExpiresAtMs: checked.forgeInput.body.expiresAtMs,
  };
}
function structuredOperationBinding(operation) {
  return {
    operationId: operation.operationId,
    publicOperationSha256: operation.publicOperationSha256,
    rawOperationId: operation.rawOperationId,
    operationProjectionSha256: operation.alias.operationProjectionSha256,
    programSha256: operation.alias.programSha256,
    closureSha256s: [...operation.alias.closureSha256s],
    effectClass: operation.publicOperation.effectClass,
    argumentNames: union([operation.publicOperation.parameterNames ?? []]),
    ...(operation.publicOperation.requestArgumentNames !== undefined ? {
      requestArgumentNames: clone(operation.publicOperation.requestArgumentNames),
      predicateArgumentNames: clone(operation.publicOperation.predicateArgumentNames),
    } : {}),
  };
}

function addressParts(value) {
  if (typeof value !== 'string') return null;
  const match = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#\s]+)(\/[^?#\s]*)?(?:[?#][^\r\n]*)?$/u.exec(value);
  if (!match) return null;
  const segments = [];
  // String normalization preserves escaped dots, slashes and placeholder names.
  for (const segment of (match[2] ?? '/').split('/').slice(1)) {
    if (segment === '..') segments.pop();
    else if (segment !== '.') segments.push(segment);
  }
  while (segments.at(-1) === '') segments.pop();
  return { origin: match[1], segments };
}

export function clientFlowAddressRelation(writeUrlTemplate, readbackUrlTemplate) {
  const write = addressParts(writeUrlTemplate);
  const read = addressParts(readbackUrlTemplate);
  if (!write || !read || write.origin !== read.origin
    || write.segments.some((segment, index) => segment !== read.segments[index])) return 'unrelated';
  return write.segments.length === read.segments.length ? 'same' : 'descendant';
}

/** Bind two explicit roles to current authenticated source, without authority. */
export function compileStructuredClientFlowPairSelection(input = {}) {
  return guarded('client_flow_pair_selection_contract_invalid', () => {
    const top = options(input);
    let tokens;
    try { tokens = snapshotStructuredOperationOptions(top.selectedOperations, ROLES); } catch {
      fail('client_flow_pair_selection_roles_invalid', 'pair roles must be inert exact tokens');
    }
    if (ROLES.some(role => typeof tokens[role] !== 'string' || !TOKEN.test(tokens[role]))
      || tokens.write === tokens.readback) {
      fail('client_flow_pair_selection_roles_invalid', 'pair roles require two distinct exact public tokens');
    }
    const checked = validateAuthenticatedClientFlowOperationCatalog(top.operationCatalog, topSource(top));
    const captured = captureStructuredOperationSelection({
      selectedOperationId: tokens.write, arguments: top.arguments ?? {}, executeRead: false,
    });
    const selected = ROLES.map(role => {
      const operation = checked.catalog.operations.find(item => item.operationId === tokens[role]);
      if (!operation || operation.status !== 'mapped') {
        fail('client_flow_pair_selection_operation_unmapped', `${role} must select a mapped operation`);
      }
      return operation;
    });
    const [write, readback] = selected.map(operation => operation.publicOperation);
    const names = Object.keys(captured.arguments).sort();
    if (!MUTATIONS.includes(write.method) || write.effectClass !== 'mutation'
      || readback.method !== 'GET' || readback.effectClass !== 'read'
      || selected[0].rawOperationId === selected[1].rawOperationId
      || !same(union(selected.map(item => item.publicOperation.parameterNames ?? [])), names)) {
      fail('client_flow_pair_selection_contract_invalid', 'pair roles or exact argument-name union do not match');
    }
    // PROBE33: a read above an action write relates only where the probe bound every slot of it.
    const raw = checked.forgeInput.body.payload.result.operations;
    const [writeTemplate, readTemplate] = selected.map(item => raw.find(operation => operation.id === item.rawOperationId).urlTemplate);
    const literal = clientFlowAddressRelation(writeTemplate, readTemplate);
    const proof = probeCheckedPair({ checked, write: selected[0], read: selected[1] });
    const addressRelation = literal === 'unrelated' && proof?.relation === 'ancestor' ? 'ancestor' : literal;
    if (addressRelation === 'unrelated') {
      fail('client_flow_pair_selection_address_unrelated', 'readback must address the write or a descendant');
    }
    const core = {
      schema: SELECTION_SCHEMA, source: structuredSelectionSource(checked),
      roles: Object.fromEntries(ROLES.map((role, index) => [role, structuredOperationBinding(selected[index])])),
      addressRelation, ...(proof ? { identityBindings: proof.bindings } : {}), argumentNames: names, argumentsSha256: captured.binding.argumentsSha256,
      verification: { form: 'before_after_readback', heldBeforeRecorded: true }, authority: authority(),
    };
    return freeze({ ...core, selectionSha256: digest(SELECTION_DOMAIN, core) });
  });
}
function topSource(top) {
  return { forgeInput: top.forgeInput, trustedKeyIds: top.trustedKeyIds, nowMs: top.nowMs };
}

/** Rejoin current source and supplied values; a recomputed digest is not proof. */
export function validateStructuredClientFlowPairSelection(value, input = {}) {
  return guarded('client_flow_pair_selection_detached', () => {
    const selection = inert(value, 'client_flow_pair_selection_detached');
    const top = options(input);
    let rebuilt;
    try {
      rebuilt = compileStructuredClientFlowPairSelection({
        ...top, selectedOperations: top.selectedOperations
          ?? Object.fromEntries(ROLES.map(role => [role, selection?.roles?.[role]?.operationId])),
      });
    } catch {
      fail('client_flow_pair_selection_detached', 'pair cannot be rebuilt from current source and arguments');
    }
    if (!same(selection, rebuilt)) fail('client_flow_pair_selection_detached', 'pair differs from current source or arguments');
    return rebuilt;
  });
}

function materializedAddress(request) {
  const value = request?.url ?? request?.href ?? request?.urlResolution?.resolvedUrl;
  let url;
  try { url = new URL(value); } catch { fail('client_flow_pair_materialization_address_detached', 'materialized request address is unreadable'); }
  return url.href;
}
/** PROBE33: two addresses can climb together and keep an ancestor's prefix, so its depth is checked against the templates too. */
function ancestorClimbed(selection, requests, top) {
  if (selection.addressRelation !== 'ancestor') return false;
  const checked = validateAuthenticatedClientFlowOperationCatalog(top.operationCatalog, topSource(top));
  const raw = checked.forgeInput.body.payload.result.operations;
  return !ROLES.every(role => addressKeepsDepth(materializedAddress(requests[role]),
    raw.find(item => item.id === selection.roles[role].rawOperationId).urlTemplate));
}
/** Private requests stay outside the durable, digest-only materialization. */
export function materializeStructuredClientFlowPairSelection(input = {}) {
  return guarded('client_flow_pair_selection_detached', () => {
    const { selection, ...top } = options(input, ['selection', ...OPTIONS]);
    const rebuilt = validateStructuredClientFlowPairSelection(selection, top);
    const captured = captureStructuredOperationSelection({
      selectedOperationId: rebuilt.roles.write.operationId, arguments: top.arguments ?? {}, executeRead: false,
    });
    const requests = {};
    const roles = {};
    for (const role of ROLES) {
      const boundArguments = Object.fromEntries(rebuilt.roles[role].argumentNames.map(name => [name, captured.arguments[name]]));
      for (const binding of rebuilt.identityBindings ?? []) {
        boundArguments[role === 'write' ? binding.write : binding.read] = captured.arguments[binding.write];
      }
      const single = { ...topSource(top), operationCatalog: top.operationCatalog,
        arguments: boundArguments };
      const operation = compileStructuredClientFlowOperationSelection({
        ...single, selectedOperationId: rebuilt.roles[role].operationId,
      });
      const materialized = materializeStructuredClientFlowOperationSelection({ ...single, selection: operation });
      requests[role] = materialized.request;
      roles[role] = materialized.record.operation;
    }
    // The admitted relation must hold for the materialized addresses too: an
    // argument that climbs the path ("../..") would otherwise read back
    // elsewhere than the write went. URL parsing resolves dot segments.
    const relationNow = (rebuilt.addressRelation === 'ancestor' ? materializedRelation : clientFlowAddressRelation)(materializedAddress(requests.write), materializedAddress(requests.readback));
    if (ancestorClimbed(rebuilt, requests, top) || relationNow !== rebuilt.addressRelation
      || !materializedIdentitiesAgree(materializedAddress(requests.write), materializedAddress(requests.readback), rebuilt.identityBindings ?? [])) {
      fail('client_flow_pair_materialization_address_detached', 'materialized addresses do not keep the admitted relation');
    }
    const core = {
      schema: 'apc-structured-client-flow-pair-materialization.v1', status: 'materialized',
      selectionSha256: rebuilt.selectionSha256, argumentsSha256: rebuilt.argumentsSha256,
      source: rebuilt.source, roles, targetRequests: 0, authority: authority(),
      catalogProgramByteEquivalenceProved: false,
    };
    return freeze({ record: { ...core,
      materializationSha256: digest('APC-STRUCTURED-CLIENT-FLOW-PAIR-MATERIALIZATION-V1', core) }, requests });
  });
}

const namesValid = value => Array.isArray(value)
  && value.every(name => typeof name === 'string' && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/u.test(name))
  && same(value, union([value]));
const hashValid = value => typeof value === 'string' && SHA256.test(value);
function originValid(value) {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && url.origin === value;
  } catch { return false; }
}
function bindingValid(value, effect) {
  if (!keys(value, ['operationId', 'publicOperationSha256', 'rawOperationId', 'operationProjectionSha256',
    'programSha256', 'closureSha256s', 'effectClass', 'argumentNames',
    ...(Object.hasOwn(value ?? {}, 'requestArgumentNames') ? ['requestArgumentNames', 'predicateArgumentNames'] : [])])) return false;
  return typeof value.operationId === 'string' && TOKEN.test(value.operationId)
    && typeof value.rawOperationId === 'string' && value.rawOperationId.length > 0 && value.effectClass === effect
    && ['publicOperationSha256', 'operationProjectionSha256', 'programSha256'].every(key => hashValid(value[key]))
    && Array.isArray(value.closureSha256s) && value.closureSha256s.length > 0
    && value.closureSha256s.every(hashValid) && namesValid(value.argumentNames)
    && (!Object.hasOwn(value, 'requestArgumentNames') || (namesValid(value.requestArgumentNames)
      && namesValid(value.predicateArgumentNames)
      && same(union([value.requestArgumentNames, value.predicateArgumentNames]), value.argumentNames)));
}
function bindingsValid(bindings, roles) {
  return Array.isArray(bindings) && bindings.every(binding => binding && binding.write === binding.read
    && roles.write.argumentNames.includes(binding.write) && roles.readback.argumentNames.includes(binding.read)
    && (binding.kind === 'path' ? keys(binding, ['kind', 'index', 'write', 'read']) && Number.isSafeInteger(binding.index) && binding.index >= 0
      : binding.kind === 'query' && keys(binding, ['kind', 'name', 'write', 'read']) && typeof binding.name === 'string'));
}
function explicitSummary(value) {
  const code = 'client_flow_verification_pairing_explicit_invalid';
  const selection = inert(value, code);
  const sourceHashes = ['catalogSha256', 'candidateSha256', 'candidateSourceSha256', 'accountBindingSha256',
    'sessionBindingSha256', 'witnessSha256', 'revalidationReceiptSha256', 'forgeInputId'];
  if (!keys(selection, ['schema', 'source', 'roles', 'addressRelation', 'argumentNames', 'argumentsSha256',
    'verification', 'authority', 'selectionSha256', ...(Object.hasOwn(selection, 'identityBindings') ? ['identityBindings'] : [])]) || selection.schema !== SELECTION_SCHEMA
    || !keys(selection.source, [...sourceHashes, 'applicationOrigin', 'catalogSignerKeyId',
      'catalogExpiresAtMs', 'forgeExpiresAtMs']) || !sourceHashes.every(key => hashValid(selection.source[key]))
    || !originValid(selection.source.applicationOrigin)
    || typeof selection.source.catalogSignerKeyId !== 'string'
    || !/^uwc-ed25519:[a-f0-9]{32}$/u.test(selection.source.catalogSignerKeyId)
    || !['catalogExpiresAtMs', 'forgeExpiresAtMs'].every(key =>
      Number.isSafeInteger(selection.source[key]) && selection.source[key] >= 0)
    || !keys(selection.roles, ROLES) || !bindingValid(selection.roles.write, 'mutation')
    || !bindingValid(selection.roles.readback, 'read')
    || selection.roles.write.operationId === selection.roles.readback.operationId
    || selection.roles.write.rawOperationId === selection.roles.readback.rawOperationId
    || !['same', 'descendant', 'ancestor'].includes(selection.addressRelation) || !namesValid(selection.argumentNames)
    || !same(selection.argumentNames, union(ROLES.map(role => selection.roles[role].argumentNames)))
    || !hashValid(selection.argumentsSha256) || !hashValid(selection.selectionSha256)
    || (Object.hasOwn(selection, 'identityBindings') && !bindingsValid(selection.identityBindings, selection.roles))
    || !same(selection.verification, { form: 'before_after_readback', heldBeforeRecorded: true })
    || !same(selection.authority, authority())) fail(code, 'explicit pair has an invalid v1 shape');
  const { selectionSha256, ...core } = selection;
  // Structural admission only; source admission remains the pair validator's job.
  if (selectionSha256 !== digest(SELECTION_DOMAIN, core)) fail(code, 'explicit pair digest differs');
  return { selectionSha256, addressRelation: selection.addressRelation,
    roles: Object.fromEntries(ROLES.map(role => [role, selection.roles[role].operationId])) };
}

/** Prefer the caller-validated motif winner, retaining an explicit fallback. */
export function selectClientFlowVerificationPairing(input = {}) {
  return guarded('client_flow_verification_pairing_motif_invalid', () => {
    const { motifSet = null, explicitSelection = null, readChosenBy = null } = snapshotStructuredOperationOptions(input,
      ['motifSet', 'explicitSelection', 'readChosenBy']);
    let derived = null;
    if (motifSet !== null) {
      // Inspect only the admitted summary, never unrelated candidate payloads.
      if (typeof motifSet !== 'object' || types.isProxy(motifSet)) {
        fail('client_flow_verification_pairing_motif_invalid', 'motif set must be an inert record');
      }
      const summary = Object.fromEntries(['schema', 'selection', 'motifSetSha256'].map(key => {
        const descriptor = Object.getOwnPropertyDescriptor(motifSet, key);
        if (!descriptor || !Object.hasOwn(descriptor, 'value') || !descriptor.enumerable) {
          fail('client_flow_verification_pairing_motif_invalid', 'motif summary must be inert data');
        }
        return [key, descriptor.value];
      }));
      const motif = inert(summary, 'client_flow_verification_pairing_motif_invalid');
      if (motif.schema !== MOTIF_SCHEMA || typeof motif.selection?.status !== 'string'
        || !Array.isArray(motif.selection.reasonCodes)) {
        fail('client_flow_verification_pairing_motif_invalid', 'motif set has an invalid schema or selection');
      }
      derived = Object.fromEntries(['candidateId', 'status', 'score', 'margin', 'reasonCodes']
        .map(key => [key, motif.selection[key]]));
    }
    const explicit = explicitSelection === null ? null : explicitSummary(explicitSelection);
    // PROBE33: the pair the probe chose ranks below one an agent named: `explicit` is the agent's own word.
    const status = derived?.status.startsWith('selected_') ? 'derived' : explicit ? (readChosenBy === 'probe' ? 'probed' : 'explicit') : 'unsupported';
    const core = {
      schema: 'apc-client-flow-verification-pairing.v1', status, derived, explicit,
      reasonCodes: status === 'unsupported'
        ? [...(derived?.reasonCodes ?? ['derived_pairing_absent']), 'explicit_pairing_absent'] : [],
      authority: authority(),
    };
    return freeze({ ...core, pairingSha256: digest('APC-CLIENT-FLOW-VERIFICATION-PAIRING-V1', core) });
  });
}
