import { fullDriveDocument, hasDriveDocument, consistentDriveDocuments, validPhysicalPage } from './apc-drive-page-admission.mjs';
// Local synchronous witness only. No browser query, event, or scheduling edge.
function captureDrivePage(meta, op) {
  try {
    if (![meta.gearDocument, meta.gearKernelEpoch, meta.gearPageBinding].every(getter => typeof getter === 'function')) return null;
    const raw = meta.gearDocument();
    const kernelEpoch = meta.gearKernelEpoch();
    if (!Number.isSafeInteger(kernelEpoch) || kernelEpoch <= 0) return null;
    const document = raw == null ? null : fullDriveDocument({ driveDocument: raw });
    if (raw == null ? op !== 'hello' : !document || document.kernelEpoch !== kernelEpoch) return null;
    const physicalPage = meta.gearPageBinding();
    return validPhysicalPage(physicalPage) ? { physicalPage, kernelEpoch, document } : null;
  } catch { return null; }
}
function sameDriveWitness(a, b) {
  return a && b && a.physicalPage === b.physicalPage && a.kernelEpoch === b.kernelEpoch
    && (a.document === null ? b.document === null : b.document !== null
      && a.document.kernelEpoch === b.document.kernelEpoch
      && a.document.documentGeneration === b.document.documentGeneration
      && a.document.since === b.document.since);
}
function witnessFitsPayload(witness, reply) {
  if (!reply || Object.hasOwn(reply, 'driveBinding')) return false;
  if (Object.hasOwn(reply, 'kernelEpoch') && reply.kernelEpoch !== witness.kernelEpoch) return false;
  if (!witness.document) return !hasDriveDocument(reply);
  const candidate = Object.hasOwn(reply, 'driveDocument') ? reply : { ...reply, driveDocument: witness.document };
  return Boolean(consistentDriveDocuments([candidate, { driveDocument: witness.document }]));
}
// AGENTEFFORT36 BEGIN
import { agentEffortFacts, agentEffortReceipt, agentEffortHelpLine } from './pure/gearbox.mjs';
// AGENTEFFORT36 END
import { createHash } from 'node:crypto';
import { readEngineSwitch, setSettleResolver } from './apc-settings.mjs';
import { renderAnswer } from '../research/experiments/exp239-warm-session-owner/client-render.mjs';
import { currentLeverRequestKey, runWithLeverDecisions } from './apc-lever-context.mjs';
import { callerKey } from './apc-host-context.mjs';
import { declaredCapability, canonicalModelId, normalizeComplexity, normalizeDriveMode } from './apc-capability-profile.mjs';
import { createCapabilityLedger } from './apc-capability-ledger.mjs';
import { struggleCapability } from './apc-capability-infer.mjs';
import { DRIVE_POLICY_REASONS, resolveLeverDecisions, resolveDriveMode, leverReplyJournal, shadowLeverTriggers, loadLeverPolicy, requestLeverOptions, LEVER_REGISTRY, STATEFUL_BINDINGS, BOOLEAN_REQUEST_LEVERS } from './apc-lever-policy.mjs';
import { createEvidenceState, advanceEvidence, CAPABILITY_RANK as rank, settingsModelForHost } from './apc-capability-layers.mjs';
import { inspectHostfacts, normalizeEffort } from './hostfacts/reader.mjs';
import { MODEL_RULES, helpWithModelRules, modelRuleSpeaks, parseModelRulesSwitch, rawRouteFailed, refusalOutcome, replyBarChanged, replyHasNext, resolveModelRules } from './apc-capability-model-rules.mjs';
import { fastHelpLine, validDriveState } from './apc-agent-command.mjs';
import { documentGate, documentIdentityOf } from './pure/look-skip.mjs';
import { projectDriveHello, projectDriveHandshake } from './apc-capability-status.mjs';
import { gearSettle, gearSettleSite, gearStart, DRIVE_STATE_READS } from './pure/gearbox.mjs';
import { inheritedSince } from './apc-drive-handshake.mjs';

// SETTLEAUTO36: facts belong to this request's callback identity, carried by
// the owner's existing async-local lever context. Never a session default.
const sessionFacts = new WeakMap();
const undeclaredSettleFacts = Object.freeze({ class: 'unknown', mode: 'standard' });
export function declareSessionFacts(sessionKey, facts) {
  if ((!sessionKey || !['object', 'function'].includes(typeof sessionKey)) || gearSettle(facts).error)
    throw new TypeError('invalid settle session facts');
  sessionFacts.set(sessionKey, { facts: Object.freeze({ ...facts }), receipt: null, navigateQuiet: null });
}
export function clearSessionFacts(sessionKey) { sessionFacts.delete(sessionKey); }
export function readSessionFacts(sessionKey = currentLeverRequestKey()) {
  return sessionFacts.get(sessionKey)?.facts ?? undeclaredSettleFacts;
}
setSettleResolver((value, options) => {
  const key = options.sessionKey ?? currentLeverRequestKey();
  const entry = sessionFacts.get(key);
  const settle = value === 'on' || value === 'off' ? value : gearSettle(readSessionFacts(key)).settle;
  if (options.site === 'navigate') {
    const decision = gearSettleSite({ site: 'navigate', settle, loadState: options.loadState ?? 'unknown' });
    if (decision.error) throw new TypeError('invalid navigate load state');
    // null is unread; undefined records a held/on/unknown read without a token.
    if (entry && options.record !== false) entry.navigateQuiet = decision.navigateQuiet ?? undefined;
    return decision.settle;
  }
  // null means unread; undefined means read with no receipt token. Keep those
  // states distinct so a later settings change cannot invent a skipped wait.
  if (entry && options.record !== false) entry.receipt = value === 'auto' && settle === 'off' ? 'auto_off' : undefined;
  return settle;
});
export function readSettleWaitsReceipt(options = {}) {
  readEngineSwitch('verification', 'settleWaits', options);
  return sessionFacts.get(options.sessionKey ?? currentLeverRequestKey())?.receipt ?? undefined;
}
function sessionSettleWaitsReceipt(sessionKey) {
  // Completion cannot claim a skipped wait when this request read no gate.
  return sessionFacts.get(sessionKey)?.receipt ?? undefined;
}
export function sessionNavigateQuietReceipt(sessionKey = currentLeverRequestKey()) {
  const entry = sessionFacts.get(sessionKey);
  return entry ? entry.navigateQuiet : null;
}

export const CAPABILITY_EPOCH_POLICY = Object.freeze({ maxEpochs: 3, windowMs: 600_000 });
export const CAPABILITY_STATE_LIMITS = Object.freeze({ callers: 1024, requests: 128, ttlMs: 3_600_000, requestTtlMs: 600_000 });
// ARRIVEANSWER36: the limit of the drive's own hand-back read (src/apc-fast-drive.mjs, compactStage); only that read is
// stamped with the address it was read on. The owner's stamp getter answers {url, documentGeneration}, or null with a
// navigation pending; it reads only what the engine already holds (no page evaluation, no protocol traffic).
export const HANDBACK_READ_LIMIT = 16000;
const pageStampOf = getter => {
  try {
    const value = getter();
    return value && typeof value.url === 'string' && Number.isSafeInteger(value.documentGeneration) ? value : null;
  } catch { return null; }
};
const validModel = value => typeof value === 'string' && value.trim() && value.length <= 256
  && !/[\x00-\x1f\x7f]/u.test(value) ? canonicalModelId(value) : null;
const digest = key => createHash('sha256').update(key).digest('hex');
const tierOf = meta => typeof meta.consumerId === 'string' && meta.consumerId.trim() && meta.consumerId.length <= 128
  ? 'consumer' : typeof meta.lease === 'string' && meta.lease.trim() && meta.lease.length <= 256
    ? 'lease' : meta.hostCtx?.sessionKey ? 'auto' : 'label';
const stateful = binding => STATEFUL_BINDINGS.includes(binding);
const emptyLedger = createCapabilityLedger().summary();
const GEAR_NOTE = 'APC can take routine steps from here: apc drive -- TASK';
const GEAR_ACTS = new Set(['clickPhrase', 'fill', 'check', 'submit', 'press', 'drag', 'scroll', 'hover', 'advance', 'navigate', 'back', 'forward']);
const gearDocumentOf = meta => {
  const value = typeof meta.gearDocument === 'function' ? meta.gearDocument() : null;
  return value && documentIdentityOf({ driveDocument: value }) && Number.isSafeInteger(value.kernelEpoch) && Number.isSafeInteger(value.documentGeneration)
    ? { kernelEpoch: value.kernelEpoch, documentGeneration: value.documentGeneration, ...(Number.isFinite(value.since) ? { since: value.since } : {}) } : null;
};
const sameGearDocument = (a, b) => {
  const expected = documentIdentityOf(a);
  // The owner may omit since; only positive epoch/generation equality permits
  // carrying the expected since into this comparison, never across documents.
  const current = inheritedSince(documentIdentityOf(b), expected);
  return documentGate({ current, items: [{ value: a, documentIdentity: expected }] }).complete;
};

const emptyProfile = (ambiguous = false, tier = null) => Object.freeze({ class: 'unknown', confidence: 0, source: 'none',
  model: null, family: null, selfReported: false, ambiguous, tier, declared: false,
  declaredClass: null, effectiveClass: 'unknown', channel: null, downgrade: null,
  boundBy: ambiguous ? 'quarantine' : 'none', binding: 'shared', provenance: 'none', epoch: 0 });

// ADAPTIVEROUTE0104: the mode this owner's own environment sets for callers that declare none (APC_DRIVE_MODE), or null.
// The owner publishes it in its session registry (owner.mjs, modeSourceProtocol 1) so a drive can tell, before it declares
// anything, whether a resolved Adaptive of its own would stand above this owner default (it never does).
export function ownerDriveModeDefault(env) { return normalizeDriveMode(env?.APC_DRIVE_MODE) ?? null; }

export function createCapabilitySession({ sessionLabel = 'default', env = {}, policy,
  journal = () => {}, now = Date.now, quarantineMs = 600_000, limits = {}, modelRules = MODEL_RULES, pageStamp = null,
  // REFUSEDUP0104: the owner's own answer, the SHA-256 of its bound task's words when that task's one correction is spent,
  // else null (src/pure/finish-push.mjs finishTaskWords; the owner holds the spent mark, finishPushSpent).
  finishSpent = () => null,
  // TASKSTATEJOINS W2 completion: the SHA-256 of the BOUND task's words whenever a task is bound (spent or not), else null.
  taskBound = () => null } = {}) {
  const callers = new Map();
  const anonymous = { key: digest(`anonymous:${sessionLabel}`), kept: new Map(), lastAt: null,
    inFlight: new Map(), quarantineUntil: 0 };
  const stickyMs = 600_000;
  const bounds = { ...CAPABILITY_STATE_LIMITS, ...limits };
  const mode = env.H2H_DECLARE_AGENT_MODEL !== undefined ? 'ARM' : 'PRODUCT';
  const defaultComplexity = normalizeComplexity(env.APC_TASK_COMPLEXITY);
  const defaultDriveMode = ownerDriveModeDefault(env);
  const ownerTaskDefault = { ...(defaultComplexity ? { complexity: defaultComplexity } : {}),
    ...(defaultDriveMode ? { driveMode: defaultDriveMode } : {}) };
  let replySeq = 0, terminal = null, generation = 0, lastSettleWaits = null, lastNavigateQuiet = null;
  const fired = Object.fromEntries(LEVER_REGISTRY.map(({ id }) => [id, 0]));
  const firedByClass = {};
  // MODELRULES32: the owner's one reading of APC_MODEL_RULES, and how often each rule reached a model.
  const ruleSwitch = parseModelRulesSwitch(env.APC_MODEL_RULES, modelRules);
  const rulesFired = {};
  const switchRow = ruleSwitch.journal ? { modelRuleSwitch: ruleSwitch.journal } : {};
  const ruleStateOf = caller => caller.ruleState ??= { noted: new Set(), spent: new Set(), refused: 0, rawRouteFailed: false };
  const emit = row => { try { journal(row); } catch { /* diagnostics cannot change replies */ } };
  policy = loadLeverPolicy(policy, { journal: emit });
  const callerKeyOf = command => callerKey({ hostCtx: command?.hostCtx, sessionLabel,
    consumerId: command?.consumerId, leaseToken: command?.lease });
  function profileFor(caller, view = caller?.view) {
    if (!caller) return emptyProfile();
    const p = view ?? emptyProfile(false, caller.tier);
    // STARTALONE0104 (R9, main 15 Nov (c)): a mode the owner's environment sets for callers declaring none is that mode for a
    // caller that declares a long task and no mode (before, any declaration replaced the owner's default whole, and the long
    // rule chose Standard). Every other declaration is as before.
    const declared = caller.taskDeclaration;
    const taskDeclaration = !declared ? ownerTaskDefault : declared.complexity === 'long' && !declared.driveMode && ownerTaskDefault.driveMode
      ? { ...declared, driveMode: ownerTaskDefault.driveMode } : declared;
    if (caller.ambiguous && now() - caller.conflictAt < quarantineMs)
      return Object.freeze({ ...emptyProfile(true, caller.tier),
        ...(taskDeclaration.driveMode ? { driveMode: taskDeclaration.driveMode } : {}),
        binding: caller.binding, mode, epoch: caller.epoch });
    const cap = stateful(caller.binding) && caller.ledger ? struggleCapability(caller.ledger.summary()) : null;
    const downgrade = cap && rank[cap.class] < rank[p.class] ? cap : null;
    return Object.freeze({ ...p, ...taskDeclaration, downgrade, effectiveClass: downgrade?.class ?? p.class,
      ambiguous: false, tier: caller.tier, binding: caller.binding, epoch: caller.epoch, mode });
  }
  function rotateBases(caller) {
    caller.lastDeltaRevision = null; caller.lastDeltaEvidence = null;
    caller.deltaEpoch = ++generation;
  }
  function clearKept(scope, reason) {
    for (const [option, entry] of scope?.kept ?? []) {
      emit({ kind: 'option-cleared', scope: scope.key, lever: entry.lever, op: entry.op, reason });
      scope.kept.delete(option);
    }
  }
  function expireKept(scope) {
    if (scope?.lastAt !== null && now() - scope?.lastAt >= stickyMs) clearKept(scope, 'idle');
  }
  function collide(caller, key, reason) {
    caller.driveState = null; caller.driveDocument = null; caller.gearNoted = false;
    clearKept(caller.options, 'collision');
    caller.conflictAt = now();
    if (caller.ambiguous) return;
    caller.ambiguous = true;
    rotateBases(caller);
    // Breakers and coping evidence survive for the lifetime of the key.
    emit({ op: 'capability-collision', epoch: caller.epoch, boundBy: 'quarantine', binding: caller.binding,
      provenance: 'none', collision: { caller: digest(key), reason, ambiguous: true } });
  }
  function openEpoch(caller, key, previousPin, nextModel) {
    caller.epoch++;
    caller.evidence = { ...caller.evidence, pins: {} };
    rotateBases(caller);
    caller.epochTimes = caller.epochTimes.filter(at => now() - at < CAPABILITY_EPOCH_POLICY.windowMs);
    // A lower fallback is not flapping. Only attested promotion to a new model
    // consumes the promotion budget; lowering still rotates bases and pins.
    if (rank[declaredCapability(nextModel)?.class ?? 'unknown'] > rank[previousPin?.class ?? 'unknown'])
      caller.epochTimes.push(now());
    if (caller.epochTimes.length > CAPABILITY_EPOCH_POLICY.maxEpochs) collide(caller, key, 'flapping');
    emit({ op: 'capability-epoch', caller: digest(key), epoch: caller.epoch, boundBy: 'none',
      binding: caller.binding, provenance: 'none', reason: 'attested-model-change' });
  }
  const protectedEvidence = caller => caller.ledger && struggleCapability(caller.ledger.summary()) !== null;
  function prune() {
    expireKept(anonymous);
    for (const [token, stream] of anonymous.inFlight) if (now() - stream.at >= bounds.requestTtlMs) anonymous.inFlight.delete(token);
    for (const [key, caller] of callers) {
      expireKept(caller.options);
      for (const [token, stream] of caller.inFlight) if (now() - stream.at >= bounds.requestTtlMs) caller.inFlight.delete(token);
      for (const [id, at] of caller.driveStarts ?? []) if (now() - at >= bounds.requestTtlMs) caller.driveStarts.delete(id);
      if (!caller.inFlight.size && !protectedEvidence(caller) && now() - caller.lastAt >= bounds.ttlMs) { clearKept(caller.options, 'idle'); callers.delete(key); generation++; }
    }
    while (callers.size > bounds.callers) {
      const idle = [...callers].find(([, c]) => !c.inFlight.size && !protectedEvidence(c));
      if (!idle) break;
      clearKept(idle[1].options, 'idle'); callers.delete(idle[0]); generation++;
    }
  }
  const callerProfile = key => profileFor(callers.get(key));
  return {
    callerKeyOf, callerProfile,
    stateCounts: () => ({ callers: callers.size, requests: [...callers.values()].reduce((n, c) => n + c.inFlight.size, 0) }),
    status: () => [...callers].map(([key, caller]) => { const p = profileFor(caller);
      return { caller: digest(key), class: p.class, boundBy: p.boundBy, binding: p.binding,
        provenance: p.provenance, epoch: p.epoch, mode, ambiguous: p.ambiguous,
        ...(caller.modeChoice ? { modeChoice: caller.modeChoice } : {}),
        ...(caller.driveRevocation ? { routing: 'revoked', driveRevocation: caller.driveRevocation } : {}) }; }),
    firedSummary: () => ({ ...fired }),
    terminalSummary() {
      if (terminal) return terminal;
      const summary = { op: 'capability-summary', boundBy: 'none', binding: 'shared', provenance: 'none', epoch: 0,
        callers: this.status(), fired: { ...fired },
        ...(lastSettleWaits === 'auto_off' ? { settleWaits: lastSettleWaits } : {}),
        ...(lastNavigateQuiet === 'off' || lastNavigateQuiet === 'off_bounded' ? { navigateQuiet: lastNavigateQuiet } : {}),
        byClass: Object.fromEntries(Object.entries(firedByClass).map(([cls, counts]) => [cls, { ...counts }])),
        ...(Object.keys(rulesFired).length ? { modelRulesFired: { ...rulesFired } } : {}), ...switchRow };
      terminal = summary; emit(summary); return summary;
    },
    begin(envelope = {}, command, { validated = true, malformed = false, metaDropped = [], metadataReasons = {} } = {}) {
      const meta = { ...command, ...envelope };
      const key = callerKeyOf(meta), tier = tierOf(meta);
      prune();
      let caller = callers.get(key);
      if (!caller) {
        caller = { key, tier, ledger: null, seenDeclarations: {}, evidence: createEvidenceState(),
          ambiguous: false, conflictAt: 0, inFlight: new Map(), leases: [], lastLease: null,
          epoch: 0, epochTimes: [], lastAt: now(), deltaEpoch: generation };
        if (callers.size >= bounds.callers) {
          const idle = [...callers].find(([, c]) => !c.inFlight.size && !protectedEvidence(c));
          if (idle) { clearKept(idle[1].options, 'idle'); callers.delete(idle[0]); caller.deltaEpoch = ++generation; }
        }
        if (callers.size < bounds.callers) callers.set(key, caller);
      }
      caller.lastAt = now();
      if (typeof meta.driveAvailable === 'boolean') caller.driveAvailable = meta.driveAvailable;
      const driveMode = normalizeDriveMode(meta.driveMode);
      const complexity = normalizeComplexity(meta.complexity);
      if (driveMode && driveMode !== (caller.taskDeclaration?.driveMode ?? defaultDriveMode)) caller.driveState = null;
      if (complexity || driveMode) caller.taskDeclaration = { ...caller.taskDeclaration,
        ...(complexity ? { complexity } : {}), ...(driveMode ? { driveMode } : {}) };
      if (caller.ambiguous && now() - caller.conflictAt >= quarantineMs) caller.ambiguous = false;
      let inspected = inspectHostfacts(meta.hostfacts, { now: now(), consumerId: meta.consumerId, hostCtx: meta.hostCtx });
      let facts = inspected.facts;
      // Defence in depth: unknown/ambiguous host metadata never attests facts.
      if (facts && (!meta.hostCtx?.host || meta.hostCtx.host === 'unknown' || facts.host !== meta.hostCtx.host ||
        facts.binding === 'call' && (!meta.consumerId || facts.agentId !== meta.consumerId) ||
        facts.binding === 'session' && (!meta.hostCtx.sessionKey || facts.hostSession !== meta.hostCtx.sessionKey))) {
        inspected = { facts: null, reason: 'host-mismatch' }; facts = null;
      }
      let binding = mode === 'ARM' && tier === 'consumer' ? 'arm' : meta.lease ? 'lease'
        : tier === 'consumer' && facts?.binding === 'call' ? 'call' : tier === 'consumer' ? 'asserted' : 'shared';
      caller.binding = binding;
      if (mode !== 'ARM' && facts && (facts.binding === 'call' ||
        !(caller.evidence.subagent || meta.hostCtx?.subagent === 'true' || facts.subagentActive))) {
        if (caller.hostEpoch !== undefined && facts.epoch < caller.hostEpoch) {
          facts = null; inspected = { facts: null, reason: 'epoch-regressed' };
        } else {
          const nextModel = validModel(facts.requestModel), pin = caller.evidence.pins[`bridge-${facts.binding}`];
          if (caller.hostEpoch !== undefined && facts.epoch > caller.hostEpoch && nextModel && pin && nextModel !== pin.model)
            openEpoch(caller, key, pin, nextModel);
          caller.hostEpoch = facts.epoch;
        }
      }
      // Binding follows final applicability (including epoch regression), not
      // merely schema validity. Capacity overflow cannot retain a safety latch,
      // so it must not retain bases or admit stateful cells either.
      binding = !callers.has(key) ? 'shared' : mode === 'ARM' && tier === 'consumer' ? 'arm' : meta.lease ? 'lease'
        : tier === 'consumer' && facts?.binding === 'call' ? 'call' : tier === 'consumer' ? 'asserted' : 'shared';
      caller.binding = binding;
      if (stateful(binding) && !caller.ledger) caller.ledger = createCapabilityLedger();
      const declarations = {};
      for (const [channel, value] of [['settings', settingsModelForHost(meta.settingsModel, meta.hostCtx?.host)],
        ['environment', mode === 'ARM' ? env.APC_AGENT_MODEL ?? meta.environmentModel : meta.environmentModel], ['session', meta.agentModel]]) {
        const model = validModel(value); if (model) declarations[channel] = model;
      }
      // A self-report is request-only: never inherit it or add it to retained
      // declaration collision history, including after a binding promotion.
      const effectiveChannel = ['environment', 'settings', 'session'].find(channel => declarations[channel] !== undefined);
      if (effectiveChannel && effectiveChannel !== 'session') {
        const value = declarations[effectiveChannel];
        if (caller.seenDeclarations[effectiveChannel] !== undefined && caller.seenDeclarations[effectiveChannel] !== value)
          collide(caller, key, 'conflicting-declarations');
        caller.seenDeclarations[effectiveChannel] = value;
      }
      const evidenceInput = { environmentModel: declarations.environment,
        settingsModel: declarations.settings, hostfacts: facts,
        hostCtx: meta.hostCtx, consumerId: meta.consumerId, binding, mode };
      const retained = advanceEvidence(caller.evidence, evidenceInput);
      // Keep the self-report only in this request's snapshot, never in the view
      // used by status, terminal summaries or another reply's current profile.
      const requestView = declarations.session
        ? advanceEvidence(caller.evidence, { ...evidenceInput, agentModel: declarations.session }).view
        : retained.view;
      caller.evidence = retained.state; caller.view = retained.view;
      caller.effort = normalizeEffort(meta.agentEffort ?? facts?.effort ?? meta.hostCtx?.effort, meta.hostCtx?.host ?? facts?.host);
      caller.condition = facts?.condition ? { present: true, source: 'hostfacts' } : null;
      const token = Symbol('request');
      const stream = { lease: meta.lease ?? null, consumer: meta.consumerId ?? null, at: now() };
      const emitter = typeof meta.hostCtx?.agentKey === 'string' ? digest(meta.hostCtx.agentKey) : null;
      if (stream.lease === null && emitter && caller.lastEmitter && caller.lastEmitter !== emitter) collide(caller, key, 'distinct-emitters');
      if (emitter) caller.lastEmitter = emitter;
      // Release (null) and a new lease are forward continuity. Only a return to
      // an older holder or genuinely overlapping holders is a collision.
      const lease = stream.lease === null ? null : digest(stream.lease);
      if (lease && lease !== caller.lastLease) {
        if (caller.leases.includes(lease)) collide(caller, key, 'interleaved-streams');
        else { caller.leases.push(lease); if (caller.leases.length > 8) caller.leases.shift(); }
        caller.lastLease = lease;
      }
      for (const other of caller.inFlight.values()) if (other.lease !== stream.lease || other.consumer !== stream.consumer)
        collide(caller, key, 'overlapping-streams');
      while (caller.inFlight.size >= bounds.requests) caller.inFlight.delete(caller.inFlight.keys().next().value);
      caller.inFlight.set(token, stream);
      const attributable = stateful(binding) && !caller.ambiguous;
      const scope = attributable ? caller.options ??= { key: digest(key), kept: new Map(), lastAt: null } : anonymous;
      const counted = !['hello', 'taskReport', 'ping'].includes(command?.op);
      const kept = new Set();
      const effectiveCommand = { ...command };
      // Replay stamps describe exact issued steps and never change kept state.
      if (counted && command?.replay === undefined && !caller.ambiguous) {
        scope.lastAt = now();
        if (!attributable) {
          const socket = envelope.pointerStream ?? null;
          if ([...anonymous.inFlight.values()].some(other => other.socket !== socket)) {
            clearKept(anonymous, 'overlap');
            anonymous.quarantineUntil = now() + quarantineMs;
          }
          while (anonymous.inFlight.size >= bounds.requests) anonymous.inFlight.delete(anonymous.inFlight.keys().next().value);
          anonymous.inFlight.set(token, { socket, at: now() });
        }
        if (validated && !malformed && command?.identityId === undefined) {
          for (const [option, lever] of Object.entries(BOOLEAN_REQUEST_LEVERS)) {
            if (!LEVER_REGISTRY.find(row => row.id === lever).operations.includes(command.op)) continue;
            if (command[option] === false) {
              if (scope.kept.delete(option)) emit({ kind: 'option-cleared', scope: scope.key, lever, op: command.op, reason: 'explicit-false' });
            } else if (command[option] === true) {
              if ((attributable || now() >= anonymous.quarantineUntil) && !scope.kept.has(option)) {
                scope.kept.set(option, { lever, op: command.op });
                emit({ kind: 'option-kept', scope: scope.key, lever, op: command.op, reason: 'explicit-true' });
              }
            } else if (command[option] === undefined && scope.kept.has(option)) {
              // Only execution sees retained options; integrity and evidence
              // consumers keep the issued command unchanged.
              effectiveCommand[option] = true;
              kept.add(lever);
            }
          }
        }
      }
      const release = () => { caller.inFlight.delete(token); anonymous.inFlight.delete(token); };
      const requested = requestLeverOptions(effectiveCommand);
      const fires = new Map(), triggers = new Map();
      let complete = false;
      const snapshotProfile = profileFor(caller, requestView);
      const snapshotEffort = caller.effort, snapshotCondition = caller.condition;
      const snapshotLedger = stateful(binding) ? caller.ledger : null;
      const snapshotConsumer = stateful(binding) && !caller.ambiguous
        ? `${key}${caller.deltaEpoch ? `:epoch:${caller.deltaEpoch}` : ''}` : null;
      const epoch = caller.deltaEpoch;
      const renderPolicy = true; // B2: every caller renders with its request decisions.
      // MODELRULES32: this request's rules, on its own profile snapshot. A caller with none takes no path below.
      const rules = resolveModelRules(snapshotProfile, { table: modelRules, ruleSwitch });
      // Fixed explicit pins retain MODEROUTE34 precedence; Auto needs owner admission.
      const autoBlocked = snapshotProfile.ambiguous || ruleSwitch.journal?.value === 'off'
        || ruleSwitch.journal?.invalid === 'malformed';
      const selectedMode = resolveDriveMode(snapshotProfile, rules);
      const routedMode = selectedMode?.mode === 'auto' && autoBlocked ? null : selectedMode;
      const modeChoice = routedMode?.mode === 'fast' && routedMode.source !== 'caller' && caller.driveAvailable === false
        ? Object.freeze({ ...routedMode, mode: 'standard', reason: DRIVE_POLICY_REASONS.unavailable }) : routedMode;
      caller.modeChoice = modeChoice;
      // H2 fact, per invocation: this invocation began (batchIndex 0) with a drive
      // hello that resolved Auto. Bounded like inFlight; cleared at the invocation's
      // last command or the request TTL. Ids only, no page or task words.
      const invocation = typeof meta.invocationId === 'string' ? meta.invocationId : null;
      if (invocation !== null && meta.batchIndex === 0) {
        caller.driveStarts?.delete(invocation);
        if (command?.op === 'hello' && meta.drive === true && normalizeDriveMode(meta.driveMode) === 'auto' && modeChoice?.mode === 'auto') {
          caller.driveStarts ??= new Map();
          while (caller.driveStarts.size >= bounds.requests) caller.driveStarts.delete(caller.driveStarts.keys().next().value);
          caller.driveStarts.set(invocation, now());
        }
      }
      // The preceding drive hello owns the batch's Auto start, before the CLI can see its reply. Only a
      // navigate carrying the client's drive-start stamp (meta.gear, added to the admitted start suffix
      // alone) derives; an agent chain without it keeps taskBy as issued.
      // fix-r12: this derivation is a CONVENIENCE, not a security boundary. It gives Auto's Ultrafast start the
      // same `by` fixed Ultrafast carries. A process writing this socket directly can set gear, invocationId,
      // batchIndex and batchSize itself (ingress accepts them) and so obtain the derivation; it gains exactly
      // what it could request by typing taskBy:'drive-run' on its own navigate, which main accepts
      // (pure/task-scope.mjs registers `by` from taskBy and keeps an existing same-task scope), and the
      // accepted-finish reset touches only the task that caller's own navigate registered.
      if (modeChoice?.mode === 'auto' && command?.op === 'navigate' && command.taskBy === 'drive' && meta.batchIndex > 0
        && meta.gear !== undefined && invocation !== null && caller.driveStarts?.has(invocation) === true)
        effectiveCommand.taskBy = gearStart({ declared: { ...(modeChoice.complexity ? { complexity: modeChoice.complexity } : {}),
          ...(rules.gearPolicy ? { gearPolicy: rules.gearPolicy } : {}) } }).gear === 'ultrafast' ? 'drive-run' : 'drive';
      if (invocation !== null && Number.isSafeInteger(meta.batchIndex) && Number.isSafeInteger(meta.batchSize)
        && meta.batchIndex >= meta.batchSize - 1) caller.driveStarts?.delete(invocation);
      if (caller.driveState && modeChoice?.mode !== 'auto') {
        caller.driveState = null; caller.driveDocument = null; caller.gearNoted = false;
      }
      let gearboxRequested = modeChoice?.mode === 'auto' || meta.gearbox === 'shadow';
      const driveHandshake = meta.drive === true || modeChoice?.mode === 'auto' && command?.op === 'hello';
      const gearDocument = gearboxRequested && (caller.driveDocument || driveHandshake || meta.driveState !== undefined)
        ? gearDocumentOf(meta) : null;
      if (gearboxRequested && caller.driveState && !sameGearDocument(caller.driveState, gearDocument)) {
        caller.driveState = null; caller.driveDocument = null; caller.gearNoted = false;
      }
      if (gearboxRequested && validated && !malformed && command?.op === 'status' && meta.driveState !== undefined) {
        caller.driveState = caller.driveRevocation || !validDriveState(meta.driveState) || !sameGearDocument(meta.driveState, gearDocument)
          ? null : structuredClone(meta.driveState);
        caller.driveDocument = caller.driveState ? gearDocument : null;
      }
      const driveChoice = gearboxRequested && driveHandshake ? resolveDriveMode(snapshotProfile, rules, { gearbox: true }) : null;
      let gearPending = null, gearNote = null;
      const prepareGear = (reply, currentDocument) => {
        if (!caller.driveState || caller.ambiguous || malformed || !validated) { gearPending = null; return; }
        const document = currentDocument === undefined ? gearDocumentOf(meta) : currentDocument;
        // R8: a pending crossing is checked against the document it moved to.
        const held = gearPending?.documentIdentity ? gearPending : caller.driveState;
        const clean = reply?.ok === true && reply?.reason !== 'confirmation_not_observed' && !reply?.candidates?.length;
        const agentAct = meta.gear === undefined && GEAR_ACTS.has(command?.op) && caller.driveState.gear === 'standard';
        // R8 (0.10.4): the hand-back agent's own clean act that moves this kernel forward to a new document carries the
        // progress there, the way the drive's own act crosses (refreshInputs): the old page's words stay behind. A new
        // task, any other document change, and everything that ended the hand-back before still end it.
        const crossing = !gearPending && agentAct && clean && !(typeof command?.task === 'string' && command.task.trim())
          && document && document.kernelEpoch === caller.driveState.documentIdentity.kernelEpoch
          && document.documentGeneration > caller.driveState.documentIdentity.documentGeneration ? document : null;
        if (!crossing && !sameGearDocument(held, document)) {
          caller.driveState = null; caller.driveDocument = null; caller.gearNoted = false; gearPending = null; gearNote = null; return;
        }
        if (gearPending) return;
        if (!agentAct) return;
        const state = { counters: { ...caller.driveState.counters }, agentSteps: caller.driveState.agentSteps }, counters = state.counters;
        if (crossing) Object.assign(state, { documentIdentity: { kernelEpoch: crossing.kernelEpoch, documentGeneration: crossing.documentGeneration, since: null },
          documentSince: null, seen: [], addressTimeouts: [], lastSignal: null, crossedTo: crossing,
          history: caller.driveState.history.flatMap(v => (v && typeof v === 'object' && !Array.isArray(v) && typeof v.line !== 'string' ? [{ op: v.op, ok: v.ok, moved: v.moved }] : [])) });
        const threshold = Math.max(1, Math.min(100, caller.driveState.policy.upshiftAfter ?? 3));
        counters.clean = clean ? Math.min(threshold, (counters.clean ?? 0) + 1) : 0;
        counters.pin = Math.max(0, (counters.pin ?? 0) - 1);
        counters.doubt = 0; counters.unchangedWaits = 0;
        if (clean) state.agentSteps = Math.min(1000000, state.agentSteps + 1);
        state.upshiftArmed = clean && counters.clean >= threshold && counters.pin === 0 && caller.driveState.chooserPresent === true;
        gearPending = state;
        if (state.upshiftArmed && (crossing || !caller.gearNoted)) gearNote = GEAR_NOTE;
      };

      const ruleClaims = [], firedRules = new Set();
      const claimRule = (spent, id, words) => { spent.add(id); ruleClaims.push({ spent, id, words }); };
      // Only words that reach the model are spent. A failed write leaves them due, and so does a reader whose rendering
      // drops them (a verbose eval prints its value alone); `printed` is the text the reply delivers.
      const settleRuleClaims = (delivered, printed) => {
        for (const { spent, id, words } of ruleClaims.splice(0)) {
          if (delivered && (printed === undefined || printed.includes(words) || printed.includes(JSON.stringify(words).slice(1, -1)))) firedRules.add(id);
          else spent.delete(id);
        }
      };
      let decisions = Object.freeze(resolveLeverDecisions(snapshotProfile, effectiveCommand, rules.levers).map(row => {
        row = { ...row, ...(kept.has(row.lever) ? { kept: true } : {}), boundBy: snapshotProfile.boundBy, binding, provenance: snapshotProfile.provenance, epoch: snapshotProfile.epoch };
        if (requested.has(row.lever)) return Object.freeze(row);
        // The resolver withholds class cells on ambiguity; no lever has an
        // every-caller cell (D-378). Deltas also require retained, attributable coping state.
        if (row.lever !== 'describe-deltas') return Object.freeze(row);
        if (snapshotProfile.ambiguous) return Object.freeze({ ...row, enabled: false });
        return Object.freeze({ ...row, enabled: stateful(binding) &&
          row.enabled && !caller.ledger?.summary().deltaNotCoping });
      }));
      // DOCREAD36: a look outside Auto that asks which document it read. The owner's document is captured HERE, before
      // the look reads the page, and compared again when the reply is built: the look is stamped only when the document
      // did not change across it (a page-initiated navigation that commits in between leaves the reply unstamped, so
      // the sender has nothing to bind to and does not act). Reviewer's tightening, docbind36 REVIEW.md.
      const lookDocument = modeChoice?.mode !== 'auto' && meta.documentIdentity !== undefined && ['describe', 'read'].includes(command?.op)
        ? gearDocumentOf(meta) : null;
      // ARRIVEANSWER36: the drive's own hand-back read (Auto, a drive gear, decided by the chooser, a `read` at the
      // hand-back's limit; keys only the drive sets) is bracketed: the page's address is captured HERE, before the
      // read reads the page, and again when its reply is built (modelRulesReply). Every other request: null, untouched.
      const handbackRead = typeof pageStamp === 'function' && modeChoice?.mode === 'auto' && meta.gear !== undefined
        && meta.decider === 'chooser' && command?.op === 'read' && command.limit === HANDBACK_READ_LIMIT;
      const readBefore = handbackRead ? pageStampOf(pageStamp) : null;
      // Capture before queued execution. Only a valid explicit read may allocate
      // a page token; a failed read may have captured but can never publish it.
      const pageWitness = meta.drivePageProof === true && validated && !malformed && !caller.ambiguous
        && metaDropped.length === 0 && Object.keys(metadataReasons).length === 0
        && [envelope, command].every(source =>
          (!Object.hasOwn(source ?? {}, 'drivePageProof') || source.drivePageProof === true)
          && !Object.hasOwn(source ?? {}, 'driveBinding')
          && !(source?.metaDropped?.length))
        && ['hello', 'describe', 'read'].includes(command?.op)
        ? captureDrivePage(meta, command.op) : null;
      let proofPayloadAdmitted = false;
      const request = {
        effectiveCommand,
        advertise: envelope.hostCtx !== undefined || meta.agentModel !== undefined || meta.environmentModel !== undefined || meta.settingsModel !== undefined,
        consumerId: snapshotConsumer,
        outputPrefix: typeof meta.outputPrefix === 'string' ? meta.outputPrefix
          : Number.isSafeInteger(meta.batchSize) && meta.batchSize > 1 ? `[${meta.batchIndex + 1}] ${command.op}: ` : '',
        renderPolicy: () => renderPolicy,
        callerProfile: () => snapshotProfile,
        modelRules: rules.ids,
        modeChoice,
        // Called at ordinary dispatch, after any earlier operation in the batch.
        documentRefusal() {
          if (modeChoice?.mode !== 'auto' && meta.documentIdentity === undefined || ['hello', 'status', 'help', 'describe', 'read', 'navigate', 'scan'].includes(command?.op)
            || meta.gear === undefined && meta.documentIdentity === undefined) return null;
          return sameGearDocument({ documentIdentity: meta.documentIdentity }, gearDocumentOf(meta)) ? null
            : { ok: false, code: 'document_changed', reason: 'document_changed', error: 'the command belongs to an earlier document' };
        },
        // A rule's reply bar; demonstrated struggle on this very session stands above it.
        replyClass: () => (snapshotProfile.downgrade ? null : rules.replyClass),
        // Called once, at the write. Null unless a rule's note is due for this caller on this reply.
        sessionNote() {
          if (complete || caller.ambiguous) return null;
          if (!rules.notes.length || !modelRuleSpeaks(command)) return gearNote;
          const { noted } = ruleStateOf(caller);
          const due = rules.notes.filter(({ id }) => !noted.has(id));
          for (const { id, words } of due) claimRule(noted, id, words);
          return [...due.map(row => row.words), ...(gearNote ? [gearNote] : [])].join('\n') || null;
        },
        // Words for this refused reply's `next`, on the delivered copy; never over a next it already has.
        refusalNext(reply) {
          if (complete || caller.ambiguous || !rules.refusals.length || replyHasNext(reply)
            || refusalOutcome(command, reply, { malformed }) !== 'refused') return null;
          const state = ruleStateOf(caller);
          if (state.rawRouteFailed) return null;
          const due = rules.refusals.find(({ id, count }) => state.refused + 1 >= count && !state.spent.has(id));
          if (!due) return null;
          claimRule(state.spent, due.id, due.words);
          return due.words;
        },
        // help's index and hello say the rules in force. A caller with no rule gets its reply back untouched.
        modelRulesReply(reply) {
          if (pageWitness) proofPayloadAdmitted = witnessFitsPayload(pageWitness, reply);
          const document = gearboxRequested && (caller.driveState || driveHandshake || meta.gear !== undefined || modeChoice?.mode === 'auto' && ['describe', 'read'].includes(command?.op))
            ? gearDocumentOf(meta) : null;
          if (gearboxRequested) prepareGear(reply, document);
          // The existing Auto LOOK carries current identity, so a stale hello cannot
          // authorize restoring a preceding document's continuation.
          if (modeChoice?.mode === 'auto' && (meta.gear !== undefined || ['describe', 'read'].includes(command?.op)) ) {
            if (document) reply = { ...reply, driveDocument: document };
          }
          // DOCREAD36 (11 Nov 2026; the read half of DOCBIND36, for stepper-gears at a Standard start): a look that
          // ASKS which document it read, by carrying a documentIdentity key (a describe or a read is never refused on
          // one), is answered with the owner's current document in every mode, so a sender outside Auto can bind its
          // next command to exactly what it looked at. Auto stamps its looks already (above); outside Auto no look
          // carries the key today, so existing traffic is unchanged. A page with a navigation pending has no document
          // to give (gearDocumentOf is null) and the reply is left as it is: the sender then cannot bind and must not act.
          // The document is the one captured before the look ran (lookDocument, in begin): see there.
          else if (lookDocument && reply?.ok === true) {
            const current = gearDocumentOf(meta);
            // Exactly the same document before and after the look: epoch, generation and since all equal.
            if (current && current.kernelEpoch === lookDocument.kernelEpoch && current.documentGeneration === lookDocument.documentGeneration
              && (current.since ?? null) === (lookDocument.since ?? null)) reply = { ...reply, driveDocument: current };
          }
          // ARRIVEANSWER36: the hand-back read's address, only when the same before and after it (address and document
          // generation both); otherwise null, which the drive reads as unknown. A route change that leaves the address
          // identical, or that goes and comes back within the read, is not seen.
          if (handbackRead && reply?.ok === true) {
            const after = pageStampOf(pageStamp);
            reply = { ...reply, readAddress: readBefore && after && readBefore.url === after.url
              && readBefore.documentGeneration === after.documentGeneration ? after.url : null };
          }
          if (['standard', 'fast', 'ultrafast'].includes(meta.gear)) reply = { ...reply, [Symbol.for('apc.gear')]: meta.gear };
          if (gearboxRequested && driveHandshake && reply?.ok === true && ['hello', 'status'].includes(command?.op)) {
            reply = { ...reply, ...(driveChoice?.gearPolicy ? { gearPolicy: driveChoice.gearPolicy,
                ...(driveChoice.gearPolicySource ? { gearPolicySource: driveChoice.gearPolicySource } : {}) } : {}),
              ...(document ? { driveDocument: document } : {}),
              ...(!caller.ambiguous && caller.driveState && sameGearDocument(caller.driveState, document) ? { driveState: structuredClone(caller.driveState) } : {}),
              // REFUSEDUP0104: the optional drive-state keys this owner reads (said only while there are any); a drive saves
              // them only to an owner that says so.
              ...(DRIVE_STATE_READS.length ? { driveStateReads: [...DRIVE_STATE_READS] } : {}) };
          }
          // REFUSEDUP0104: the owner is the source of "this task's one correction is spent": stated on every hello and status
          // reply while it is (any drive, Auto or fixed, reads it; an older drive ignores the field), never otherwise.
          if (reply?.ok === true && ['hello', 'status'].includes(command?.op)) {
            let spentTask = null;
            try { spentTask = finishSpent(); } catch { spentTask = null; }
            if (typeof spentTask === 'string' && /^[a-f0-9]{64}$/u.test(spentTask)) reply = { ...reply, finishSpentTask: spentTask };
            // TASKSTATEJOINS W2 completion: which task is bound here (the same hash), so a drive with no --url for ANOTHER task
            // stops at once, spent or not. A reply field the drive reads (79 bytes), never a model's.
            let boundTask = null;
            try { boundTask = taskBound(); } catch { boundTask = null; }
            if (typeof boundTask === 'string' && /^[a-f0-9]{64}$/u.test(boundTask)) reply = { ...reply, boundTask };
          }
          if (reply?.ok === true && ['hello', 'help', 'status'].includes(command?.op)
            && (['shadow', 'off'].includes(meta.gearbox) || ['on', 'off'].includes(meta.gearboxDoneToAgent))) {
            // Only a declared gearbox switch rewrites the reply; otherwise the caller's own object stays untouched.
            reply = { ...reply,
              ...(['shadow', 'off'].includes(meta.gearbox) ? { gearbox: meta.gearbox } : {}),
              ...(['on', 'off'].includes(meta.gearboxDoneToAgent) ? { gearboxDoneToAgent: meta.gearboxDoneToAgent } : {}) };
          }
          if (modeChoice && reply?.ok === true && ['hello', 'help', 'status'].includes(command?.op)) {
            if (command.op === 'help' && Array.isArray(reply.topics)) {
              let text = reply.text ?? `topics: ${reply.topics.join(' · ')}`;
              for (const mode of ['fast', 'ultrafast']) if (text.startsWith(`${fastHelpLine(mode)}\n\n`))
                text = text.slice(fastHelpLine(mode).length + 2);
              reply = { ...reply, text: `${fastHelpLine(modeChoice.mode) || 'STANDARD MODE: drive steps with APC page commands.'}\n${modeChoice.reason} (${modeChoice.source})\n\n${text}` };
            }
            reply = { ...reply, modeChoice,
              // The existing hello can recover a retained no-chooser handoff
              // when this drive now has a chooser; ordinary replies add no field.
              ...(command.op === 'hello' && modeChoice !== routedMode ? { routedModeChoice: routedMode } : {}),
              fast: { mode: modeChoice.mode,
                ...(modeChoice.mode !== 'standard' ? { run: 'apc drive --url URL -- TASK' } : {}) } };
          }
          if (rules.ids.length && reply?.ok === true) {
            if (command?.op === 'hello') reply = { ...reply, modelRules: rules.ids, ...switchRow };
            else if (command?.op === 'help') reply = helpWithModelRules(reply, rules.ids,
              { table: modelRules, ruleSwitch: ruleSwitch.journal, base: `topics: ${(reply.topics ?? []).join(' · ')}` });
          }
          if (command?.op === 'hello' && reply?.ok === true) {
            const expected = normalizeDriveMode(meta.driveExpectedMode);
            // The caller reports only the running mode. This owner determines
            // revocation and supplies its own current handshake as evidence.
            // A replacement also acknowledges routing already revoked by a
            // prior owner; the drive retains that original trigger separately.
            const projection = projectDriveHello(reply);
            const handshake = projectDriveHandshake(projection, { now });
            caller.driveRevocation = expected || meta.driveRoutingRevoked === true
              ? caller.driveRevocation ?? (meta.driveRoutingRevoked === true || projection.modeChoice?.mode !== expected ? { reason: 'owner_revoked', handshake } : null) : null;
            if (caller.driveRevocation) {
              caller.driveState = null; caller.driveDocument = null; caller.gearNoted = false;
              gearPending = null; gearNote = null;
              reply = { ...reply, routing: 'revoked', driveRevocation: caller.driveRevocation };
              delete reply.driveState; delete reply.driveDocument;
            }
          }
// AGENTEFFORT36 BEGIN
          if (validated && !malformed && reply && typeof reply === 'object') {
            if (command?.op === 'status') { const facts = agentEffortFacts(); if (facts.agentEffort) reply = { ...reply, ...facts }; }
            if (command?.op === 'navigate' && (complexity || typeof command.task === 'string' && command.task.trim())) {
              const facts = agentEffortReceipt(complexity ?? 'unknown', metaDropped.includes('agentEffort') ? null : meta.agentEffort, { dropped: metaDropped.includes('agentEffort') });
              if (facts.recommendedAgentEffort) reply = { ...reply, ...facts };
            }
            if (command?.op === 'help' && reply.ok === true && (!command.topic || command.topic === 'status')) {
              // Core (7 Nov 2026): the structured key always; the text line only where the reply already has text (no new shape).
              const facts = agentEffortFacts(), line = agentEffortHelpLine();
              if (facts.agentEffort) reply = { ...reply, ...facts };
              if (line && typeof reply.text === 'string' && !reply.text.includes(line)) reply = { ...reply, text: `${reply.text}\n${line}` };
            }
          }
// AGENTEFFORT36 END
          return reply;
        },
        // Delivery invokes this after asynchronous discovery and before writing.
        // It rechecks the pre-read witness; it never retokens an old payload.
        ...(pageWitness ? { finalizeDriveProof(value) {
          if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
          let reply = value;
          if (Object.hasOwn(value, 'driveBinding')) {
            const { driveBinding: _untrustedProof, ...baseline } = value;
            reply = baseline;
          }
          if (!proofPayloadAdmitted || complete || caller.ambiguous || epoch !== caller.deltaEpoch || reply?.ok !== true
            || reply.error || reply.code || caller.driveRevocation || reply.routing === 'revoked'
            || reply.revoked === true || reply.driveRevocation) return reply;
          const current = captureDrivePage(meta, command.op);
          if (!sameDriveWitness(pageWitness, current) || !witnessFitsPayload(pageWitness, reply)) return reply;
          return { ...reply, kernelEpoch: pageWitness.kernelEpoch,
            ...(pageWitness.document ? { driveDocument: { ...pageWitness.document } } : {}),
            driveBinding: { physicalPage: pageWitness.physicalPage } };
        } } : {}),
        get decisions() { return request.refreshDecisions(); },
        refreshDecisions() {
          if (!requested.has('describe-deltas') && caller.ledger?.summary().deltaNotCoping && decisions.some(row => row.lever === 'describe-deltas' && row.enabled))
            decisions = Object.freeze(decisions.map(row => row.lever === 'describe-deltas'
              ? Object.freeze({ ...row, enabled: false, trigger: 'breaker:deltaNotCoping' }) : row));
          return decisions;
        },
        // Socket detach releases accounting, but an executing request still owns its facts.
        // Finish/cancel revoke them; abandoned requests leave only weak keys.
        detach: release,
        cancel() { settleRuleClaims(false); complete = true; release(); clearSessionFacts(request.fire); },
        refresh() { request.refreshDecisions(); return request; },
        shadow(lever, trigger) { if (!complete) triggers.set(lever, trigger); },
        fire(lever, trigger) {
          if (complete) return;
          triggers.set(lever, trigger);
          if (request.decisions.some(row => row.lever === lever && row.enabled)) fires.set(lever, trigger);
        },
        deltasEnabled() { return request.decisions.some(row => row.lever === 'describe-deltas' && row.enabled); },
        finish(reply, bytes, { delta = false, compact = false, compactText = null, fullCompactText = null, url = null,
          elidedTargetNotFound = false, targetNotFoundAfterDelta = false, documentRevision = null, delivered = true, deliveredAt = new Date(now()).toISOString(), ...delivery } = {}) {
          if (complete) return;
          if (gearboxRequested) prepareGear(reply);
          const settleWaits = sessionSettleWaitsReceipt(request.fire);
          const navigateQuiet = sessionNavigateQuietReceipt(request.fire);
          lastSettleWaits = settleWaits;
          if (navigateQuiet !== null) lastNavigateQuiet = navigateQuiet;
          clearSessionFacts(request.fire);
          complete = true;
          release();
          if (delivered && gearPending) {
            const { crossedTo, ...progress } = gearPending;
            Object.assign(caller.driveState, progress);
            // R8: the hand-back now lives on the new document; its once-per-document note starts over there.
            if (crossedTo) { caller.driveDocument = crossedTo; caller.gearNoted = false; }
            if (gearNote && (delivery.renderedText === undefined || delivery.renderedText.includes(GEAR_NOTE))) caller.gearNoted = true;
          }
          settleRuleClaims(delivered, delivery.renderedText);
          // Delivered or not, and for good: no success or fresh count brings the advice back to this session.
          if (rawRouteFailed(command, reply)) ruleStateOf(caller).rawRouteFailed = true;
          if (delivered && rules.refusals.length) {
            const outcome = refusalOutcome(command, reply, { malformed }), state = ruleStateOf(caller);
            if (outcome === 'refused') state.refused++;
            else if (outcome === 'other') state.refused = 0;
            else if (outcome === 'succeeded') { state.refused = 0; state.spent.clear(); }
          }
          if (delivered && stateful(binding) && !caller.ambiguous && epoch === (caller.deltaEpoch ?? 0) && command.op !== 'recipe' && !command.replay) {
            const sameDeltaDocument = documentRevision !== null && documentRevision !== undefined
              && documentRevision === caller.lastDeltaRevision;
            const evidence = caller.lastDeltaEvidence;
            const target = typeof command.phrase === 'string' ? command.phrase : command.label;
            const quoted = typeof target === 'string' && target.length > 0 ? JSON.stringify(target) : null;
            const provenElision = sameDeltaDocument && reply?.code === 'not_found' && reply?.ok === false
              && ['clickPhrase', 'fill', 'check', 'submit', 'press', 'hover', 'upload', 'drag'].includes(command.op)
              && quoted !== null && evidence?.full.includes(quoted) === true && !evidence.compact.includes(quoted);
            caller.ledger.record(command, reply,
              { validated, malformed, delta, compact, compactText, url,
                elidedTargetNotFound: provenElision || sameDeltaDocument && elidedTargetNotFound,
                targetNotFoundAfterDelta: sameDeltaDocument && targetNotFoundAfterDelta,
                invocationId: meta.invocationId, batchIndex: meta.batchIndex, batchSize: meta.batchSize });
            if (delta) {
              caller.lastDeltaRevision = documentRevision;
              // Ephemeral caller-only proof. Over-budget or unknown text is
              // never clipped into a false claim that a target was elided.
              caller.lastDeltaEvidence = typeof compactText === 'string' && typeof fullCompactText === 'string'
                && Buffer.byteLength(compactText) <= 65_536 && Buffer.byteLength(fullCompactText) <= 65_536
                ? { compact: compactText, full: fullCompactText } : null;
            } else if (documentRevision !== caller.lastDeltaRevision) caller.lastDeltaEvidence = null;
          }
          for (const [id, reason] of shadowLeverTriggers(command, reply)) if (!triggers.has(id)) triggers.set(id, reason);
          // Direct unit/integration callers use the same legacy text renderer.
          // The socket seam supplies exact mode-specific bytes, including zero
          // when delivery failed before any representation was prepared.
          if (!Number.isSafeInteger(bytes) || bytes < 0) bytes = delivered
            ? Buffer.byteLength(`${request.outputPrefix}${runWithLeverDecisions([], () => renderAnswer(command.op, reply, { verbose: true }))}\n`) : 0;
          const kind = command.op === 'hello' && !compact ? 'negotiation' : 'reply';
          const rows = kind !== 'negotiation'
            ? leverReplyJournal(decisions, fires, bytes, { ...delivery, delivered, deliveredAt, triggers }) : [];
          for (const row of rows) if (row.fired) {
            fired[row.lever] = (fired[row.lever] ?? 0) + 1;
            const counts = firedByClass[row.class] ??= Object.fromEntries(LEVER_REGISTRY.map(({ id }) => [id, 0]));
            counts[row.lever]++;
          }
          // A rule fired only when delivered bytes differ because of it: its printed words, a lever it switched that altered
          // this reply against its control, a describe it withheld deltas from whose delta differed from the full text, a
          // cut its bar changed. A choice with no measured difference stays armed: `modelRules` alone says only that.
          for (const row of rows) {
            const choice = rules.levers?.[row.lever];
            if (delivered && choice && decisions.find(d => d.lever === row.lever).ruleChanged === true
              && (row.fired || row.trigger === 'shadow:describe-difference')) firedRules.add(choice.rule);
          }
          const bar = request.replyClass();
          if (delivered && bar !== null && replyBarChanged(command, reply, bar, snapshotProfile.effectiveClass)) firedRules.add(rules.replyRule);
          for (const id of firedRules) rulesFired[id] = (rulesFired[id] ?? 0) + 1;
          const profile = request.callerProfile();
          const current = profileFor(caller);
          emit({ kind, ...(settleWaits === 'auto_off' ? { settleWaits } : {}),
            ...(navigateQuiet === 'off' || navigateQuiet === 'off_bounded' ? { navigateQuiet } : {}), boundBy: profile.boundBy, binding: profile.binding, provenance: profile.provenance, epoch: profile.epoch, replySeq: ++replySeq, delivered, deliveredAt, caller: digest(key),
            current: { class: current.class, boundBy: current.boundBy, binding: current.binding, provenance: current.provenance, epoch: current.epoch, mode, ambiguous: current.ambiguous },
            profile: { class: profile.class, confidence: profile.confidence, source: profile.source,
              selfReported: profile.selfReported, ambiguous: profile.ambiguous, tier,
              declared: profile.declared, declaredClass: profile.declaredClass, effectiveClass: profile.effectiveClass,
              binding: profile.binding, provenance: profile.provenance, model: profile.model, channel: profile.channel, downgrade: profile.downgrade, boundBy: profile.boundBy, epoch: profile.epoch, mode,
              layers: profile.layers ?? null },
            effort: snapshotEffort ?? { host: 'unknown', scale: 'unknown', value: null }, condition: snapshotCondition,
            facts: { present: !!facts, ...(facts ? { binding: facts.binding } : inspected.reason ? { reason: inspected.reason } : {}) },
            ...(metaDropped.length ? { meta: { dropped: metaDropped, reasons: metadataReasons } } : {}),
            selfReport: meta.agentModel ? { present: true, ignored: mode === 'ARM' || profile.boundBy !== 'self-report'
              || declaredCapability(meta.agentModel)?.class === 'unknown' || declaredCapability(meta.agentModel)?.class !== profile.class, class: declaredCapability(meta.agentModel)?.class ?? 'unknown' } : null,
            demonstrated: snapshotLedger?.summary() ?? emptyLedger,
            ...(snapshotLedger?.summary().deltaNotCoping ? { deltaRecoveryReason:
              snapshotLedger?.events().find(event => event.type === 'deltaNotCoping')?.reason ?? null } : {}),
            ...(delivery.comparisons ? { comparisons: delivery.comparisons } : {}),
            ...(rules.ids.length ? { modelRules: rules.ids } : {}),
            ...(modeChoice ? { modeChoice } : {}),
            ...(['standard', 'fast', 'ultrafast'].includes(meta.gear) ? { gear: meta.gear } : {}),
            ...(['chooser', 'agent', 'opening'].includes(meta.decider) ? { decider: meta.decider } : {}),
            ...(caller.driveRevocation ? { routing: 'revoked', driveRevocation: caller.driveRevocation } : {}),
            ...(firedRules.size ? { modelRulesFired: [...firedRules] } : {}), ...switchRow,
            decisions, levers: rows.map(row => ({ ...row, boundBy: decisions.find(d => d.lever === row.lever).boundBy, binding: profile.binding, provenance: profile.provenance, epoch: profile.epoch })), fired: { ...fired } });
        },
      };
      // Only this request's explicit declaration, never its retained/inferred profile.
      // Capability's 'standard' model class is conservatively the kit's unknown row.
      // The declaration anchor keeps its provenance even when a bridge or response
      // wins the profile. A request-local self-report still takes precedence here.
      const inheritedDeclaration = !declarations.session
        && requestView.layers.identity.some(anchor => anchor.source === 'inherited');
      const declaredClass = snapshotProfile.ambiguous || inheritedDeclaration ? 'unknown'
        : declaredCapability(declarations.session ?? declarations[effectiveChannel])?.class;
      const settleMode = meta.gear ?? driveMode ?? defaultDriveMode ?? 'standard';
      declareSessionFacts(request.fire, {
        class: ['strong', 'light'].includes(declaredClass) ? declaredClass : 'unknown',
        mode: ['standard', 'fast', 'ultrafast'].includes(settleMode) ? settleMode : 'fast',
      });
      stream.request = request;
      return request.refresh();
    },
  };
}
