// Host-only adapters for the compiler and the fact consumers. Ports constructed
// with a registry bind the proof core to it: the owner passes the shipped
// registry, a test may pass its own. Ports constructed without one have no backend
// authority and cannot certify a task. No setting, flag or command selects a registry.
// No clocks, browser access, page input, requests, or owner settings are read here.
//
// The facts come from the host (task-proof-host.mjs): the freshness facts from
// the kernel's and the owner's existing outputs, the page proof from the gated
// finish's one measurement. The proof core's freshness admission is the closed
// quiescence rule over the measurement's own bracketed read
// (task-proof-quiescence-admission.mjs); without a measurement there is no
// read, and FRESHNESS stays an outstanding need.
import { admitTaskBinding, taskContractEcho } from './task-contract-verifier.mjs';
import { createTaskDoneProofPorts } from './task-done-proof.mjs';
import { adaptTaskProofProducerFacts } from './task-proof-producer-adapter.mjs';
export { createTaskDoneProofPorts } from './task-done-proof.mjs';
import { isDeepStrictEqual } from 'node:util';
import { compileTaskContract } from './task-contract.mjs';
import { evaluateTaskProofFreshness } from './task-proof-freshness-reader.mjs';
import { admitTaskProofQuiescence, taskProofReadLedger } from './task-proof-quiescence-admission.mjs';
import { claimObligationAddressLeaves } from './task-done-address-claims.mjs';

const clone = value => structuredClone(value);
const need = (requirement, index, prefix = 'obligation') => {
  const kind = requirement.kind ?? requirement.obligationKind ?? 'UNCONSUMED';
  const clause = requirement.clause ?? (prefix === 'guard' ? kind : `O-${kind}`);
  return { requirementId: `${prefix}:${index}:${kind}`, id: requirement.id ?? (kind === 'CLOSED' ? 'N-CLOSURE' : `N-${kind}`),
    kind: 'check', obligationKind: kind, need: requirement.need ?? `the required ${kind.toLowerCase()}`,
    clause, why: requirement.why ?? 'page proof unavailable',
    check: typeof requirement.check === 'string' ? requirement.check : `${clause}: independently confirm the exact requirement`,
    requirement: clone(requirement) };
};

function compile(text, context = {}) {
  const result = compileTaskContract(text, context), contract = result.contract;
  return { ...(contract ?? {}), closed: result.outcome === 'contract' && contract?.closed === true,
    proofContract: contract, compilerSidecar: result.sidecar,
    obligations: (contract?.obligations ?? []).map((row, index) => need(row, index)),
    guards: (contract?.guards ?? []).map((kind, index) => need({kind}, index, 'guard')),
    unconsumed: (result.needs ?? []).map((row, index) => need(row, index, 'compiler')) };
}

// Availability is a raw fact join, not CLOSED. Every omitted coverage fact is
// adverse, and opaque roots remain unavailable even if ordinary DOM was read.
function availability(P) {
  const reasons = [], a = P?.availability, c = P?.coverage;
  if (!P || a?.available !== true || a?.complete !== true) reasons.push('projection_unavailable');
  if (a?.unknown || a?.discarded || a?.truncated || a?.capped || a?.budgetExceeded
    || (a?.capsHit ?? []).length || (a?.parserLosses ?? []).length || (a?.remainingOpaque ?? []).length) reasons.push('adverse_projection_availability');
  if ((c?.capsHit ?? []).length || (c?.parserLosses ?? []).length || (c?.remainingOpaque ?? []).length) reasons.push('adverse_projection_coverage');
  for (const key of ['documentComplete', 'allRegionsRead', 'hiddenControlsRead', 'openShadowRootsRead',
    'relevantFramesRead', 'relevantClosedRootsResolved', 'addressComplete', 'queryOccurrencesComplete']) {
    if (c?.[key] !== true) reasons.push(`coverage_${key}_unavailable`);
  }
  return { available: reasons.length === 0, complete: reasons.length === 0, reasons };
}

const known = value => value !== null && value !== undefined && value !== '';
const same = (a, b) => isDeepStrictEqual(a, b);
const generation = value => typeof value === 'string' && value.length > 0 || Number.isSafeInteger(value) && value >= 0;
const strictRevision = revision => typeof revision?.url === 'string' && /^https?:\/\//u.test(revision.url)
  && generation(revision.documentGeneration) && Number.isSafeInteger(revision.navigationEpoch)
  && revision.navigationEpoch >= 0 && revision.navigationPending === false;

// Display receipts come from the finish reply's own evidence: each value the
// reply says shown (in view, uncovered, on a settled look of an unchanged page)
// and the line that says it, as the host states them per emitted batch. A value
// the reply does not say shown is not shown, and is named. A finish label is
// host custody: it is given only to the receipts of this owner's own batches,
// in owner order, under one unchanged settled revision. A reply receipt names
// no page node; joining it to a projection's cell is the adapter's to refuse.
function finishReceiptCustody(command, facts) {
  const chain = facts.answerChain, runtime = facts.proofRuntime, finishId = runtime?.finish?.id;
  const operation = typeof finishId === 'string' && /^owner-finish:[1-9]\d*$/u.test(finishId) ? Number(finishId.slice(13)) : null;
  const batches = chain?.batches, reasons = [], needs = [];
  if (command.op !== 'finish' || runtime?.op !== 'finish' || !Number.isSafeInteger(operation)
    || facts.hostHistoryComplete !== true || runtime.hostBound !== true || runtime.conflict !== false
    || chain?.ownerContinuation !== true || !strictRevision(chain?.strictRevision) || !known(chain?.bindingGeneration)
    || !['generationAtEntry', 'generationAtProof', 'generationAtEmission'].every(key => runtime[key] === chain.bindingGeneration)
    || !Array.isArray(batches) || !batches.length || batches.at(-1)?.ownerOperation !== operation) reasons.push('finish_owner_chain_unavailable');
  const stamped = []; let prior = 0;
  for (const batch of Array.isArray(batches) ? batches : []) {
    if (!Number.isSafeInteger(batch?.ownerOperation) || batch.ownerOperation <= prior || batch.ownerOperation > operation
      || batch.receiptAvailable !== true || !Array.isArray(batch.receipts)) { reasons.push('finish_batch_membership_unavailable'); continue; }
    prior = batch.ownerOperation;
    for (const receipt of batch.receipts) {
      if (receipt?.source !== 'finish.reply' || receipt.shown !== true || typeof receipt.rawValue !== 'string' || !receipt.rawValue
        || typeof receipt.line !== 'string' || !same(receipt.strictRevision, chain.strictRevision)) { reasons.push('finish_reply_receipt_unavailable'); continue; }
      stamped.push({ ...clone(receipt), finishId });
    }
  }
  const evidence = facts.finishEvidence;
  if (!evidence || !Array.isArray(evidence.items) || !evidence.items.length) reasons.push('finish_reply_evidence_unavailable');
  if (evidence && !Array.isArray(evidence.asked)) reasons.push('finish_values_not_explicit');
  for (const value of Array.isArray(evidence?.asked) ? [...new Set(evidence.asked)] : []) {
    if (stamped.some(receipt => receipt.rawValue === value)) continue;
    const item = (Array.isArray(evidence.items) ? evidence.items : []).find(row => row?.name === value);
    needs.push({ code: 'N-PRESENTATION', need: 'the answer value shown', value,
      reason: !item ? 'not_shown_as_given' : item.clipped === true ? 'clipped' : evidence.changed === true ? 'page_changed'
        : evidence.unknown === true ? 'look_unknown' : 'not_shown' });
  }
  if (!stamped.length) reasons.push('finish_receipts_empty');
  const complete = reasons.length === 0 && needs.length === 0;
  return { complete, reasons: [...new Set(reasons)], needs, receipts: complete ? stamped : [] };
}

// Node-bound display receipts, from the gated finish's own measurement. They
// stand only beside a complete reply custody (the kernel's evidence look said
// every asked value shown) and only for this finish's one batch: each receipt
// names a page node that the proof read found displayed (inside the view, met
// by the hit test at every sampled point) under the same binding, the same
// owner input count and the same settled revision. An occurrence or a
// constraint source that is not displayed has no receipt; every asked value
// needs at least one displayed occurrence of its own.
const geometry = box => ['x', 'y', 'width', 'height'].every(key => Number.isFinite(box?.[key])) && box.width > 0 && box.height > 0;
function displayReceiptCustody(command, facts, reply) {
  const chain = facts.answerChain, finishId = facts.proofRuntime?.finish?.id, m = facts.finalMeasurement;
  const batches = Array.isArray(chain?.batches) ? chain.batches : [], batch = batches.at(-1), reasons = [], needs = [];
  if (command.op !== 'finish' || reply?.complete !== true) reasons.push('finish_reply_custody_incomplete');
  if (batches.length !== 1) reasons.push('finish_spans_several_replies');
  if (!m || m.complete !== true || m.bindingStable !== true || m.revisionStable !== true
    || m.bindingGeneration !== chain?.bindingGeneration || m.ownerOperation !== batch?.ownerOperation
    || m.documentGeneration !== chain?.strictRevision?.documentGeneration || !Array.isArray(batch?.displayReceipts)) reasons.push('finish_measurement_unavailable');
  const stamped = [];
  for (const receipt of Array.isArray(batch?.displayReceipts) ? batch.displayReceipts : []) {
    if (receipt?.available === false || receipt?.inView !== true || receipt.hitTest !== true || receipt.uncovered !== true || receipt.covered === true) continue;
    if (receipt.bindingGeneration !== chain?.bindingGeneration || receipt.inputGeneration !== m?.inputGeneration
      || !strictRevision(receipt.strictRevision) || !same(receipt.strictRevision, chain?.strictRevision) || !geometry(receipt.box)
      || receipt.valueComplete !== true || receipt.truncated === true || (receipt.capsHit ?? []).length
      || receipt.finishId !== undefined && receipt.finishId !== finishId) { reasons.push('finish_physical_receipt_unavailable'); continue; }
    stamped.push({ ...clone(receipt), finishId });
  }
  for (const value of Array.isArray(facts.finishEvidence?.asked) ? [...new Set(facts.finishEvidence.asked)] : []) {
    if (stamped.some(receipt => typeof receipt.sourceKind !== 'string' && receipt.rawValue === value)) continue;
    needs.push({ code: 'N-PRESENTATION', need: 'the answer value displayed on a page node', value, reason: 'no_displayed_occurrence' });
  }
  if (!stamped.some(receipt => typeof receipt.sourceKind !== 'string')) reasons.push('finish_receipts_empty');
  const complete = reasons.length === 0 && needs.length === 0;
  return { complete, reasons: [...new Set(reasons)], needs, receipts: complete ? stamped : [] };
}

// The obligations' declared address leaves, from the join's own claims. Each
// claim must still name this contract's obligation, kind and requested value.
function contractWithAddressClaims(contract, claims) {
  if (!Array.isArray(claims) || !claims.length || !Array.isArray(contract?.obligations)) return contract;
  const kind = o => String(o?.kind ?? '').replace(/^O-/u, '');
  const out = { ...clone(contract), obligations: contract.obligations.map(o => clone(o)) };
  for (const claim of claims) {
    const matches = out.obligations.filter((o, i) => (o.id ?? `${kind(o)}:${i}`) === claim?.obligation);
    // One claim per obligation, for an obligation that declares no leaf itself.
    if (matches.length !== 1 || kind(matches[0]) !== claim.kind || matches[0].want !== claim.value
      || Object.hasOwn(matches[0], 'addressLeaves') || !['string', 'date'].includes(claim.type)
      || !Array.isArray(claim.path) || !claim.path.length || !claim.path.every(part => typeof part === 'string' && part.length > 0)) return contract;
    matches[0].addressLeaves = [{ path: [...claim.path], type: claim.type, value: claim.value }];
  }
  return out;
}

export function createTaskDonePorts({ registry } = {}) {
  const bound = registry !== undefined;
  const proofPorts = createTaskDoneProofPorts(bound ? { registry, admitFreshness: admitTaskProofQuiescence } : null);
  const ports = {
    admit: admitTaskBinding,
    echo: taskContractEcho,
    compile,
    freshness: evaluateTaskProofFreshness,
    availability,
    ...proofPorts,
    // The proof core reads an obligation's address leaf only from the contract.
    // The receipt's own join supplies it; without a claim nothing changes.
    prove(contract, binding, projection, freshnessFacts, runtimeFacts) {
      return proofPorts.prove(contractWithAddressClaims(contract, freshnessFacts?.addressClaims),
        binding, projection, freshnessFacts, runtimeFacts);
    },
    receipt(command, facts = {}) {
      if (!['finish','verify'].includes(command?.op)) return null;
      const rawProjection = facts.projection ?? null;
      const runtimeFacts = {...facts.runtimeFacts, ...facts.proofRuntime};
      const custody = command.op === 'finish' ? finishReceiptCustody(command, facts) : null;
      const display = command.op === 'finish' ? displayReceiptCustody(command, facts, custody) : null;
      const rawReadLedger = facts.readLedger ? taskProofReadLedger(facts.readLedger) : null;
      const adapted = bound && rawProjection ? adaptTaskProofProducerFacts({
        projection: rawProjection, readLedger: rawReadLedger, receipts: display?.receipts ?? [],
        finishId: runtimeFacts.finish?.id, rootPresence: facts.rootPresence, runtimeFacts,
        measurement: facts.finalMeasurement ?? null, producerFreshness: facts.freshness,
        contract: facts.proofContract, binding: facts.proofBinding,
      }) : null;
      const projection = adapted?.projection ?? null;
      // The host join the reader leaves open: which address leaves carry the
      // contract's own requested values.
      const join = adapted?.projection && facts.proofContract ? claimObligationAddressLeaves({
        contract: facts.proofContract, projection: adapted.projection, source: rawProjection }) : null;
      // The closed rule over the host's four facts. It travels with the facts;
      // it is not an admission of the proof core's ledger routes.
      // The document-load reading of "the address carries the obligations" is this join's: every obligation the
      // site applies through its controls is claimed and the address holds no leaf beyond the claimed ones.
      const producerFreshness = facts.freshness?.documentLoad ? { ...clone(facts.freshness),
        documentLoad: { ...clone(facts.freshness.documentLoad), exactQsLeavesCarryObligation: join?.carried === true } } : clone(facts.freshness ?? null);
      const freshnessFacts = { quiescence: evaluateTaskProofFreshness(facts.freshness),
        producerFreshness,
        // The core's own inputs: the measurement's bracketed reads and the owner's op marks.
        ...(adapted?.readLedger ? { readLedger: adapted.readLedger } : {}),
        ...(facts.freshness?.inputDispatches ? { inputDispatches: clone(facts.freshness.inputDispatches) } : {}),
        ...(join?.claims.length ? {addressClaims: join.claims} : {}) };
      return clone({ projection, runtimeFacts, freshnessFacts,
        producerSource: adapted ? adapted.source : null,
        producerDiagnostics: adapted?.diagnostics ?? [],
        finishReceiptCustody: custody, displayReceiptCustody: display,
        rootClosure: facts.rootClosure ?? null, finalMeasurement: facts.finalMeasurement ?? null,
        // Private audit only: the evidence class of every claimed address leaf.
        ...(join ? {addressClaims: join.claims, addressClaimsDeclined: join.declined} : {}),
        rootPresence: facts.rootPresence ?? null,
        runtimeFactsReason: facts.runtimeFactsReason ?? null,
        proofMs: facts.proofMs ?? null,
        availability: availability(projection),
        proofCoreAvailable: bound, refused: facts.refused === true });
    },
  };
  return Object.freeze(ports);
}

export const taskDonePorts = createTaskDonePorts();
