// PROBE33 ([0094], [C021]): the identity-slot probe over a signed catalog. It builds each mapped operation's request program,
// re-materializes it with markers and pairs what agrees. It sends nothing: no read, no write, no session. The outcome is a
// candidate, never confirmed: it says which read addresses what a write addresses, not that the write does anything.
import { drainSteps } from './after-delivery-slices.mjs';
import { compileApplicationSourceFetchProgram } from './application-source-fetch-program.mjs';
import { compileCallSiteRequestProgram } from './application-call-site-request.mjs';
import { materializeSourceFetchRequestProgram } from './source-fetch-request-program.mjs';
import {
  identitySlotMarker,
  operationSlotMap,
  pairAddressesAgree,
  pairIdentitySlots,
  rankedCandidates,
  templatesRefused,
} from './pure/identity-slot-probe.mjs';

const SCHEMA = 'apc-identity-slot-probe.v1';
const WRITE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];
const MAX_ATTEMPTS = 20_000;
const MAX_ESTABLISHED = 512;
const NATIVE_BUDGET_MS = 250;
const authority = () => ({ dispatchAuthority: false, verificationAuthority: false, capabilityAuthority: false, approvalAuthority: false });
const value = index => `apcslotvalue${index}x`;

export function identitySlotProbeEnabled(env = process.env) { return env.APC_IDENTITY_SLOT_PROBE !== 'off'; }

function materialize(program, values) {
  const request = materializeSourceFetchRequestProgram(program, { arguments: values });
  return { url: request.url, fragmentStripped: request.fragmentStripped };
}
function baseValues(program) { return Object.fromEntries(program.argumentNames.map((name, index) => [name, value(index)])); }

function slotMapOf(program) {
  try {
    const values = baseValues(program);
    const marker = identitySlotMarker(Object.values(values));
    const base = materialize(program, values);
    const probes = program.argumentNames.map(argument => ({ argument, identity: values[argument], marker,
      request: materialize(program, { ...values, [argument]: marker }) }));
    return operationSlotMap({ base, probes });
  } catch { return null; }
}

/** Per binding, one identity through both programs, then one marker through both. */
function reMaterialized(write, read, bindings) {
  const identities = bindings.map((_binding, index) => value(index + 100));
  const marker = identitySlotMarker(identities);
  const shared = (program, side) => {
    const values = baseValues(program);
    bindings.forEach((binding, index) => { values[binding[side]] = identities[index]; });
    return values;
  };
  const writeValues = shared(write.program, 'write');
  const readValues = shared(read.program, 'read');
  const samples = bindings.map((binding, index) => ({
    identity: identities[index],
    write: materialize(write.program, writeValues), read: materialize(read.program, readValues),
    writeMarked: materialize(write.program, { ...writeValues, [binding.write]: marker }),
    readMarked: materialize(read.program, { ...readValues, [binding.read]: marker }),
  }));
  return { samples, marker };
}
function agrees(write, read, relation, bindings) {
  try {
    const { samples, marker } = reMaterialized(write, read, bindings);
    return samples.every((sample, index) => pairAddressesAgree({ relation, bindings: [bindings[index]], samples: [sample], identity: sample.identity, marker }));
  } catch { return false; }
}

// A program build and its slot map are separate steps; a native program that parses its artifact can be long on its own.
function* slotted(operation, nativeUntilMs, now) {
  if (operation.slotMap !== undefined) return operation;
  // A native program parses its artifact; a listing does not wait for many of them. A call-site program costs microseconds.
  if (operation.native && now() > nativeUntilMs) { operation.slotMap = null; return operation; }
  try { operation.program = operation.compile(); } catch { operation.program = null; }
  yield;
  operation.slotMap = operation.program ? slotMapOf(operation.program) : null;
  yield;
  return operation;
}
/** `worked` is false when the templates alone settled the pair: that costs a string compare, the rest costs programs. */
function* probePairSteps(write, read, nativeUntilMs, now) {
  const early = templatesRefused(write.urlTemplate, read.urlTemplate);
  if (early) return { verdict: { refused: early }, worked: false };
  yield* slotted(write, nativeUntilMs, now); yield* slotted(read, nativeUntilMs, now);
  const verdict = pairIdentitySlots({ write: write.slotMap, read: read.slotMap, method: write.method, predicate: read.predicate === true });
  if (verdict.refused) return { verdict, worked: true };
  if (!agrees(write, read, verdict.relation, verdict.bindings)) return { verdict: { refused: 'pair_disagrees' }, worked: true };
  return { verdict: { ...verdict, distance: Math.abs(write.slotMap.segments.length - read.slotMap.segments.length) }, worked: true };
}
/** One write and one read: {relation, basis, bindings, distance} or {refused}. A program is built only for a pair that can relate. */
export function probePair(write, read, nativeUntilMs = Infinity) {
  return drainSteps(probePairSteps(write, read, nativeUntilMs, Date.now)).verdict;
}

function operationOf(record, raw, artifacts, runtimeBaseUrl) {
  const operation = raw.get(record.rawOperationId);
  if (!operation) return null;
  const pub = record.publicOperation;
  return { token: record.operationId, method: pub.method, effectClass: pub.effectClass, urlTemplate: operation.urlTemplate, predicate: (pub.predicateArgumentNames?.length ?? 0) > 0, native: !operation.clientCall,
    compile: () => (operation.clientCall ? compileCallSiteRequestProgram({ operation, runtimeBaseUrl })
      : compileApplicationSourceFetchProgram({ operation, artifacts, runtimeBaseUrl })) };
}

/** The mapped operations of a catalog body, each with its program and slot map. */
export function probeOperationsOf({ catalogOperations, rawOperations, artifacts, runtimeBaseUrl }) {
  const raw = new Map(rawOperations.map(item => [item.id, item]));
  const writes = [];
  const reads = [];
  for (const record of catalogOperations) {
    const pub = record.publicOperation;
    if (record.status !== 'mapped' || !pub) continue;
    const isWrite = ['mutation', 'removal'].includes(pub.effectClass) && WRITE_METHODS.includes(pub.method);
    const isRead = pub.effectClass === 'read' && pub.method === 'GET';
    if (!isWrite && !isRead) continue;
    const operation = operationOf(record, raw, artifacts, runtimeBaseUrl);
    if (operation) (isWrite ? writes : reads).push(operation);
  }
  return { writes, reads };
}

// Pairs the templates settle are cheap enough to run this many between two suspension points.
const CHEAP_PAIRS_PER_STEP = 128;
/**
 * Every write against every read, suspended after each program build, each slot map, each pair that was tried, and every
 * CHEAP_PAIRS_PER_STEP pairs the templates settled. A call-site program costs microseconds; a native one parses its artifact
 * and is a step of its own. `active` is the job's work time so far, which the native budget counts instead of the wall
 * clock. Sends nothing; `targetRequests` stays zero by construction.
 */
export function* probeOperationsSteps({ writes, reads, nativeBudgetMs = NATIVE_BUDGET_MS, active = Date.now }) {
  const nativeUntilMs = active() + nativeBudgetMs;
  const refused = {};
  const candidates = [];
  let attempted = 0;
  let established = 0;
  let truncated = false;
  let cheap = 0;
  for (const write of writes) {
    const own = [];
    for (const read of reads) {
      if (attempted >= MAX_ATTEMPTS || established >= MAX_ESTABLISHED) { truncated = true; break; }
      attempted += 1;
      const { verdict, worked } = yield* probePairSteps(write, read, nativeUntilMs, active);
      if (worked || ++cheap >= CHEAP_PAIRS_PER_STEP) { cheap = 0; yield; }
      if (verdict.refused) { refused[verdict.refused] = (refused[verdict.refused] ?? 0) + 1; continue; }
      established += 1;
      own.push({ write: write.token, readback: read.token, writeMethod: write.method, writeEffectClass: write.effectClass ?? 'mutation', writeTemplate: write.urlTemplate, readTemplate: read.urlTemplate,
        relation: verdict.relation, basis: verdict.basis, slots: verdict.bindings.length, bindings: verdict.bindings, distance: verdict.distance });
    }
    candidates.push(...rankedCandidates(own));
  }
  return Object.freeze({ schema: SCHEMA, settlement: 'candidate', candidates,
    counts: { writes: writes.length, reads: reads.length, attempted, established, leaders: candidates.filter(item => item.leader).length, refused },
    truncated, targetRequests: 0, authority: authority() });
}
/** Every write against every read, to the end. */
export function probeOperations(input) { return drainSteps(probeOperationsSteps(input)); }

/** The statement inside a signed envelope, unverified: the capture that holds it just made it. */
export function decodeCatalogBody(envelope) {
  return JSON.parse(Buffer.from(envelope.envelope.payload, 'base64').toString('utf8'));
}
/** The probe over what a capture just acquired, suspended wherever its steps allow. */
export function* probeCapturedCatalogSteps(capture, { active = Date.now } = {}) {
  const evidence = capture.compilerEvidence;
  const catalogOperations = decodeCatalogBody(capture.operationCatalog).operations ?? [];
  yield;
  const runtimeBaseUrl = decodeCatalogBody(capture.witness).predicate.authenticatedEntry.url;
  const artifacts = evidence.artifacts.map(({ url, source, bodySha256 }) => ({ url, source, bodySha256 }));
  yield;
  return yield* probeOperationsSteps({ ...probeOperationsOf({ catalogOperations, rawOperations: evidence.result.operations, artifacts, runtimeBaseUrl }), active });
}
/** The probe over what a capture just acquired. */
export function probeCapturedCatalog(capture) { return drainSteps(probeCapturedCatalogSteps(capture)); }
const forgeSource = forgeInput => {
  const payload = forgeInput.body.payload;
  return { rawOperations: payload.result.operations, artifacts: payload.artifacts.map(({ url, source, bodySha256 }) => ({ url, source, bodySha256 })),
    runtimeBaseUrl: decodeCatalogBody(forgeInput.body.provenance.witness).predicate.authenticatedEntry.url };
};
/** The probe over a catalog and its forge input, for admission. */
export function probeForgeCatalog({ forgeInput, operationCatalog }) {
  return probeOperations(probeOperationsOf({ ...forgeSource(forgeInput), catalogOperations: decodeCatalogBody(operationCatalog).operations ?? [] }));
}
/** The binding proof for one pair of a source-checked catalog. It remains part of the run's selection. */
export function probeCheckedPair({ checked, write, read }) {
  if (!identitySlotProbeEnabled()) return null;
  try {
    const source = forgeSource(checked.forgeInput);
    const { writes, reads } = probeOperationsOf({ ...source, catalogOperations: [write, read] });
    if (writes.length !== 1 || reads.length !== 1) return null;
    const verdict = probePair(writes[0], reads[0]);
    return verdict.refused ? null : verdict;
  } catch { return null; }
}
/** One pair of a checked catalog: true only for a read above an action write with every slot bound. */
export function probeAncestorPair(input) { return probeCheckedPair(input)?.relation === 'ancestor'; }
