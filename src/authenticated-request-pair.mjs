// REQUEST33 ([C013], claims 6–7, FIG. 11's selector): the production caller of client-flow-verification-pairing.mjs.
// Admits the two tokens as a pair, asks the selector, and materializes both inert before any before-read is sent. A
// derived triple selected with margin outranks the pair: the pair then runs only as a declared lighter form ([C014]).
import {
  compileStructuredClientFlowPairSelection,
  materializeStructuredClientFlowPairSelection,
  selectClientFlowVerificationPairing,
} from './client-flow-verification-pairing.mjs';
import { compileAuthenticatedClientFlowLifecycleMotifSet } from './client-flow-lifecycle-motif.mjs';
import { REQUEST_PAIRING_PROBE_PROVENANCE, REQUEST_PAIRING_PROVENANCE } from './pure/request-pairing-record.mjs';
import { identitySlotProbeEnabled, probeForgeCatalog } from './client-flow-identity-slot-probe.mjs';
import { candidateCanLead } from './pure/identity-slot-probe.mjs';

export class AuthenticatedRequestPairError extends Error {
  constructor(code, message) { super(message); this.name = 'AuthenticatedRequestPairError'; this.code = code; }
}
const fail = (code, message) => { throw new AuthenticatedRequestPairError(code, message); };

function unionArguments(selection) {
  const out = { ...selection.writeArguments };
  for (const [name, value] of Object.entries(selection.readArguments)) {
    if (Object.hasOwn(out, name) && out[name] !== value) fail('request_arguments_conflict', `${name} differs between the write and the read`);
    out[name] = value;
  }
  return out;
}
const templateOf = (raw, id) => raw.find(item => item.id === id) ?? null;
/** PROBE33: the read the probe chose stands only if the current catalog still establishes the pair. */
function assertProbedPair({ forgeInput, operationCatalog, write, readback }) {
  if (!identitySlotProbeEnabled()) fail('request_probe_disabled', 'identity-slot probing is disabled; name a read explicitly');
  const { candidates } = probeForgeCatalog({ forgeInput, operationCatalog });
  if (!candidates.some(item => item.write === write && item.readback === readback && candidateCanLead(item))) fail('request_probe_stale', 'the probe no longer establishes this pair; list the operations again');
}

export function admitRequestPair({ forgeInput, operationCatalog, selection, contract, trustedKeyIds, nowMs, motifs = compileAuthenticatedClientFlowLifecycleMotifSet }) {
  const argumentsValue = unionArguments(selection);
  const common = { forgeInput, operationCatalog, arguments: argumentsValue, trustedKeyIds, nowMs };
  const selected = compileStructuredClientFlowPairSelection({ ...common,
    selectedOperations: { write: selection.writeOperationId, readback: selection.readOperationId } });
  const raw = forgeInput.body.payload.result.operations;
  const write = templateOf(raw, selected.roles.write.rawOperationId);
  const read = templateOf(raw, selected.roles.readback.rawOperationId);
  let motifSet = null;
  try {
    const intent = `${write.method} ${new URL(write.urlTemplate.replace(/\{[^}]+\}/gu, 'x')).pathname}`;
    motifSet = motifs({ forgeInput, intent, arguments: argumentsValue, trustedKeyIds, nowMs });
  } catch { motifSet = null; } // No lifecycle on this source: the scorer has nothing to select.
  const probed = contract.readChosenBy === 'probe';
  if (probed) assertProbedPair({ forgeInput, operationCatalog, write: selection.writeOperationId, readback: selection.readOperationId });
  const pairing = selectClientFlowVerificationPairing({ motifSet, explicitSelection: selected, ...(probed ? { readChosenBy: 'probe' } : {}) });
  if (pairing.status === 'unsupported') fail('request_pair_unsupported', pairing.reasonCodes.join(','));
  if (pairing.status === 'derived' && contract.form !== 'read_write_read') {
    // [C014]: the lighter form is a declared choice, never a silent substitute for the lifecycle.
    fail('request_derived_lifecycle_selected', 'the lifecycle proves this write left nothing behind; declare the lighter form to run the pair');
  }
  const materialized = materializeStructuredClientFlowPairSelection({ ...common, selection: selected });
  return Object.freeze({
    selection: selected, pairing, materialized,
    facts: Object.freeze({ writeMethod: write.method, writeTemplate: write.urlTemplate, readTemplate: read.urlTemplate,
      write: selection.writeOperationId, readback: selection.readOperationId,
      relation: selected.addressRelation, ...(write.clientCall ? { inferenceStatus: 'inferred_from_client_code' } : {}),
      source: pairing.status === 'derived' ? 'derived' : probed ? 'probed' : 'named',
      provenance: pairing.status === 'derived' ? REQUEST_PAIRING_PROVENANCE.derived : probed ? REQUEST_PAIRING_PROBE_PROVENANCE : REQUEST_PAIRING_PROVENANCE.named }),
  });
}
