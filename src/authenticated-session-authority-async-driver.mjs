import { createHash } from 'node:crypto';
import { capturedAttemptJournalAsyncAuthorityMethods, isAttemptJournal } from './attempt-journal.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { validateAuthenticatedSessionAuthorityStore } from './authenticated-session-authority-store.mjs';
import {
  authenticatedSessionAuthorityAnchorFromRestoreAuthority,
  authenticatedSessionAuthorityAnchorSha256,
} from './authenticated-session-authority-head.mjs';
import {
  DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES,
  DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID,
  validateDeviceAuthorityCustodyOperationResult,
  validateDeviceAuthorityCustodyMutationReceipt,
} from './device-authority-custody-protocol.mjs';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256 = /^[a-f0-9]{64}$/u;
const MAX_SCOPES = 65_536;
const MAX_QUEUED = 128;
const STORE_METHODS = ['status', 'readScope', 'enrollScope', 'allocateOwner',
  'advanceScope', 'listScopes', 'acknowledgeReceipt'];
const DRIVER_IDENTITIES = new WeakMap();
const VERIFIED_REMOTE_RECORDS = new WeakMap();

export class AsyncAuthenticatedSessionAuthorityExternalizationError extends Error {
  constructor(code, message, { cause } = {}) {
    super(message, { cause });
    this.name = 'AsyncAuthenticatedSessionAuthorityExternalizationError';
    this.code = code;
  }
}

function fail(suffix, message) {
  throw new AsyncAuthenticatedSessionAuthorityExternalizationError(
    `authenticated_session_async_authority_${suffix}`, message,
  );
}

function checkedFlow(flowId) {
  if (!UUID.test(flowId ?? '')) fail('identity_invalid', 'authority flow identity is invalid');
  return flowId;
}

function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value)
    && canonicalJson(Object.keys(value).sort()) === canonicalJson([...keys].sort());
}

const digest = anchor => anchor === null ? null : authenticatedSessionAuthorityAnchorSha256(anchor);
const recordDigest = record => createHash('sha256')
  .update('APC-ASYNC-AUTHORITY-VERIFIED-RECORD-V1\0')
  .update(canonicalJson(record, { maxBytes: DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES })).digest('hex');
const sameHead = (left, right) => left !== null && right !== null
  && left.authorityRevision === right.authorityRevision
  && left.authorityHeadSha256 === right.authorityHeadSha256
  && left.restoreAuthoritySha256 === right.restoreAuthoritySha256
  && canonicalJson(left.externalization) === canonicalJson(right.externalization);

function result(flowId, status, authorityRevision = null) {
  return Object.freeze({
    schema: 'apc-authenticated-session-async-authority-reconciliation.v1',
    flowId, status, authorityRevision, asynchronous: true,
    providerOff: true, productionReady: false,
  });
}

/**
 * Explicit async J2/store integration. This is not a CheckpointKeyring, capsule
 * custodian, or sync ColdFlow driver. The supplied transport owns connection
 * deadlines; ambiguous mutations remain durably prepared for exact replay.
 */
export class AsyncAuthenticatedSessionAuthorityExternalizationDriver {
  #journal;
  #journalMethods;
  #store;
  #now;
  #actor;
  #initialized = false;
  #queue = Promise.resolve();
  #queued = 0;

  constructor({ journal, store, expectedActorContextSha256, now = Date.now } = {}) {
    const journalMethods = capturedAttemptJournalAsyncAuthorityMethods();
    if (!isAttemptJournal(journal) || typeof now !== 'function'
      || !SHA256.test(expectedActorContextSha256 ?? '')
      || Object.values(journalMethods).some(method => typeof method !== 'function')) {
      fail('contract_invalid', 'async reconciliation requires its native journal and clock');
    }
    validateAuthenticatedSessionAuthorityStore(store);
    this.#journal = journal;
    this.#journalMethods = journalMethods;
    this.#actor = expectedActorContextSha256;
    this.#store = Object.freeze(Object.fromEntries(STORE_METHODS.map(name => {
      const method = store[name];
      return [name, (...args) => Reflect.apply(method, store, args)];
    })));
    this.#now = now;
    DRIVER_IDENTITIES.set(this, { journal, store, expectedActorContextSha256 });
    Object.defineProperty(this, 'asynchronous', { value: true, enumerable: true });
  }

  #native(name, ...args) {
    if (!isAttemptJournal(this.#journal)) fail('journal_closed', 'authority journal is no longer live');
    return Reflect.apply(this.#journalMethods[name], this.#journal, args);
  }

  #enqueue(work) {
    if (this.#queued >= MAX_QUEUED) return Promise.reject(
      new AsyncAuthenticatedSessionAuthorityExternalizationError(
        'authenticated_session_async_authority_queue_full', 'authority reconciliation queue is full'));
    this.#queued += 1;
    const task = this.#queue.then(work);
    this.#queue = task.catch(() => undefined);
    return task.finally(() => { this.#queued -= 1; });
  }

  #time() {
    const value = this.#now();
    if (!Number.isSafeInteger(value) || value < 0) fail('clock_invalid', 'authority clock is invalid');
    return value;
  }

  async #handshake() {
    const raw = await this.#store.status();
    // Actor expectation comes from the caller's independent selected binding,
    // never from the reply. Other echoed metadata supplies shape checks only;
    // none of this is private-peer or production admission proof.
    const value = JSON.parse(canonicalJson(raw, { maxBytes: DEVICE_AUTHORITY_CUSTODY_MAX_FRAME_BYTES }));
    if (value.claimedClient?.actorContextSha256 !== this.#actor) {
      fail('actor_mismatch', 'broker actor differs from the independently selected authority binding');
    }
    const checked = validateDeviceAuthorityCustodyOperationResult(value, {
      operation: 'handshake',
      payload: { supportedProtocols: [DEVICE_AUTHORITY_CUSTODY_PROTOCOL_ID], client: {
        name: 'apc', version: '0.8.0',
        installationId: value.claimedClient?.installationId,
        instanceId: value.claimedClient?.instanceId,
        actorContextSha256: this.#actor,
      } },
    });
    if (this.#initialized && !checked.store.initialized) {
      fail('store_reset', 'previously initialized broker custody cannot become uninitialized within a driver');
    }
    this.#initialized = checked.store.initialized;
  }

  async #rpc(operation, payload, mutationId = null) {
    let response;
    if (operation === 'scope.read') response = await this.#store.readScope(payload.scope);
    else if (operation === 'scope.inventory') response = await this.#store.listScopes(payload);
    else if (operation === 'scope.enroll') response = await this.#store.enrollScope({
      scope: payload.scope, anchor: payload.anchor, mutationId,
    });
    else if (operation === 'owner.allocate') response = await this.#store.allocateOwner({ ...payload, mutationId });
    else if (operation === 'scope.advance') response = await this.#store.advanceScope({ ...payload, mutationId });
    else if (operation === 'receipt.ack') response = await this.#store.acknowledgeReceipt(payload);
    else fail('operation_invalid', 'unsupported authority reconciliation operation');
    const checked = validateDeviceAuthorityCustodyOperationResult(response, {
      operation, payload, mutationId, actorContextSha256: this.#actor,
    });
    if (['scope.enroll', 'owner.allocate', 'scope.advance'].includes(operation)) this.#initialized = true;
    return checked;
  }

  async #readScope(flowId) {
    if (!this.#initialized) return null;
    return (await this.#rpc('scope.read', { scope: flowId })).record;
  }

  #intents(flowId, authorityRevision) {
    const intents = this.#native('readAuthenticatedSessionAuthorityStoreIntents', flowId, authorityRevision);
    if (intents.some(intent => intent.actorContextSha256 !== this.#actor)) {
      fail('actor_mismatch', 'persisted authority intent belongs to a different broker actor');
    }
    return intents;
  }

  #settledReadState(flowId, expectedHead = null) {
    const head = this.#native('readAuthenticatedSessionAuthorityHead', flowId);
    if (head === null || expectedHead !== null && !sameHead(head, expectedHead)
      || head.externalization.status !== 'externalized'
      || head.externalization.externalAuthorityRevision !== head.authorityRevision
      || head.externalization.externalAuthorityHeadSha256 !== head.authorityHeadSha256) {
      fail('head_changed', 'journal authority changed while reading its remote checkpoint frontier');
    }
    if (this.#native('readPendingAuthenticatedSessionAuthorityExternalization', flowId) !== null) {
      fail('target_changed', 'journal authority remains pending while reading its remote checkpoint frontier');
    }
    const intents = this.#intents(flowId, head.authorityRevision);
    const finalIntents = intents.filter(intent => ['scope.enroll', 'scope.advance'].includes(intent.operation));
    if (finalIntents.length !== 1 || finalIntents[0].phase !== 'acknowledged'
      || finalIntents[0].receipt === null || intents.some(intent => intent.phase !== 'acknowledged')) {
      fail('settlement_incomplete', 'journal authority has no exact acknowledged remote settlement');
    }
    return { head, finalIntent: finalIntents[0] };
  }

  #projectRemoteCheckpointHighWater(flowId, state, remote, verifiedDigest) {
    if (remote === null || recordDigest(remote) !== verifiedDigest
      || remote.body.innerAnchorSha256 !== state.finalIntent.targetAuthorityAnchorSha256
      || remote.body.innerAuthorityRevision !== state.head.authorityRevision
      || canonicalJson(remote.body.innerAnchor.restoreAuthority) !== canonicalJson(state.head.restoreAuthority)
      || remote.body.innerAnchor.restoreAuthority.custodyHead.sessionGeneration
        !== state.head.restoreAuthority.custodyHead.sessionGeneration
      || remote.body.innerAnchor.restoreAuthority.custodyHead.checkpointEpoch
        !== state.head.restoreAuthority.custodyHead.checkpointEpoch
      || remote.body.innerAnchor.restoreAuthority.custodyHead.capsuleSha256
        !== state.head.restoreAuthority.custodyHead.capsuleSha256) {
      fail('readback_mismatch', 'remote authority record differs from the exact settled journal frontier');
    }
    const custodyHead = state.head.restoreAuthority.custodyHead;
    return Object.freeze({
      scope: flowId,
      sessionGeneration: custodyHead.sessionGeneration,
      checkpointEpoch: custodyHead.checkpointEpoch,
      capsuleSha256: custodyHead.capsuleSha256,
    });
  }

  #assertLocalTarget(flowId, head, targetDigest) {
    const current = this.#native('readAuthenticatedSessionAuthorityHead', flowId);
    if (!sameHead(current, head)) {
      fail('head_changed', 'journal authority changed while awaiting the store');
    }
    const pending = this.#native('readPendingAuthenticatedSessionAuthorityExternalization', flowId);
    if (head.externalization.status === 'pending' && pending === null
      || pending !== null && (!sameHead(pending.head, head)
        || pending.targetAuthorityAnchorSha256 !== targetDigest)) {
      fail('target_changed', 'journal authority target changed while awaiting the store');
    }
    return current;
  }

  #prepare(pending, operation, payload) {
    return this.#native('prepareAuthenticatedSessionAuthorityStoreIntent', {
      flowId: pending.head.flowId, authorityRevision: pending.head.authorityRevision,
      actorContextSha256: this.#actor,
      targetAuthorityAnchorSha256: pending.targetAuthorityAnchorSha256, operation, payload,
    });
  }

  #currentIntent(intent) {
    const head = this.#native('readAuthenticatedSessionAuthorityHead', intent.flowId);
    if (!head || head.authorityRevision !== intent.authorityRevision) {
      fail('head_changed', 'journal authority changed while awaiting its persisted mutation');
    }
    this.#assertLocalTarget(intent.flowId, head, intent.targetAuthorityAnchorSha256);
    const current = this.#intents(intent.flowId, intent.authorityRevision)
      .find(value => value.mutationId === intent.mutationId);
    const immutable = value => value && ({
      schema: value.schema, flowId: value.flowId, authorityRevision: value.authorityRevision,
      actorContextSha256: value.actorContextSha256,
      targetAuthorityAnchorSha256: value.targetAuthorityAnchorSha256,
      operation: value.operation, mutationId: value.mutationId,
      payload: value.payload, inputSha256: value.inputSha256,
    });
    if (!current || canonicalJson(immutable(current)) !== canonicalJson(immutable(intent))
      || (intent.receipt !== null && canonicalJson(current.receipt) !== canonicalJson(intent.receipt))) {
      fail('intent_changed', 'persisted authority mutation changed while awaiting the store');
    }
    return current;
  }

  async #applyIntent(intent) {
    let current = this.#currentIntent(intent);
    let receipt = current.receipt;
    if (current.phase === 'prepared') {
      // No retry here. If transport fails, its original durable ID/payload
      // remains the only admissible request on a later reconciliation call.
      const reply = await this.#rpc(current.operation, current.payload, current.mutationId);
      current = this.#currentIntent(current);
      receipt = reply.receipt;
    }
    const record = await this.#readScope(current.flowId);
    current = this.#currentIntent(current);
    if (record === null) fail('receipt_missing', 'applied authority receipt has no surviving remote record');
    validateDeviceAuthorityCustodyMutationReceipt(receipt, { record });
    if (receipt.mutationId !== current.mutationId || receipt.inputSha256 !== current.inputSha256
      || receipt.operation !== current.operation || receipt.scope !== current.flowId) {
      fail('receipt_detached', 'authority receipt differs from the exact persisted mutation');
    }
    if (current.receipt !== null && canonicalJson(current.receipt) !== canonicalJson(receipt)) {
      fail('receipt_changed', 'broker reply differs from the already persisted authority receipt');
    }
    if (current.phase === 'prepared') current = this.#native('recordAuthenticatedSessionAuthorityStoreReceipt', {
      mutationId: current.mutationId, receipt,
    });
    return { intent: current, record };
  }

  async #ackIntent(intent) {
    let current = this.#currentIntent(intent);
    if (!current.receipt) fail('receipt_missing', 'authority receipt must be applied before acknowledgement');
    await this.#rpc('receipt.ack', { mutationId: current.mutationId, inputSha256: current.inputSha256 });
    current = this.#currentIntent(current);
    return this.#native('acknowledgeAuthenticatedSessionAuthorityStoreReceipt', { mutationId: current.mutationId });
  }

  #ackLocal(flowId, observedAuthorityAnchor) {
    const input = { flowId, observedAuthorityAnchor, nowMs: this.#time() };
    try {
      return this.#native('acknowledgeAuthenticatedSessionAuthorityExternalization', input);
    } catch (error) {
      if (this.#native('readPendingAuthenticatedSessionAuthorityExternalization', flowId) !== null) throw error;
      const replay = this.#native('acknowledgeAuthenticatedSessionAuthorityExternalization', input);
      if (replay.acknowledged !== false) fail('ack_recovery_invalid', 'local authority ACK recovery was not idempotent');
      return replay;
    }
  }

  async #settleTarget(head, targetDigest, applied) {
    const { intent, record } = applied;
    if (record.body.innerAnchorSha256 !== targetDigest || record.body.pendingOwnerSerial !== null) {
      fail('readback_mismatch', 'remote authority did not settle the exact inner target and owner');
    }
    this.#assertLocalTarget(head.flowId, head, targetDigest);
    this.#ackLocal(head.flowId, record.body.innerAnchor);
    const settledHead = this.#native('readAuthenticatedSessionAuthorityHead', head.flowId);
    await this.#ackIntent(intent);
    const observed = await this.#readScope(head.flowId);
    const final = this.#assertLocalTarget(head.flowId, settledHead, targetDigest);
    if (observed === null || observed.currentSelectorSha256 !== record.currentSelectorSha256
      || observed.body.innerAnchorSha256 !== targetDigest
      || final.externalization.status !== 'externalized'
      || this.#intents(head.flowId, head.authorityRevision).some(value => value.phase !== 'acknowledged')) {
      fail('settlement_incomplete', 'authority reconciliation did not finish its exact journal and broker ACKs');
    }
    const settled = result(head.flowId, 'externalized', head.authorityRevision);
    VERIFIED_REMOTE_RECORDS.set(settled, recordDigest(observed));
    return settled;
  }

  async #reconcileFlow(flowId) {
    const pending = this.#native('readPendingAuthenticatedSessionAuthorityExternalization', flowId);
    const head = this.#native('readAuthenticatedSessionAuthorityHead', flowId);
    let remote = await this.#readScope(flowId);
    if (head === null) {
      if (this.#native('readAuthenticatedSessionAuthorityHead', flowId) !== null) {
        fail('head_changed', 'journal authority appeared while awaiting the store');
      }
      if (remote !== null) fail('external_orphan', 'remote authority scope has no surviving journal head');
      return result(flowId, 'unenrolled');
    }
    const fresh = this.#native('readAuthenticatedSessionAuthorityHead', flowId);
    if (!sameHead(fresh, head)) {
      fail('head_changed', 'journal authority changed while awaiting the store');
    }
    if (pending !== null) this.#assertLocalTarget(flowId, head, pending.targetAuthorityAnchorSha256);
    if (head.externalization.status === 'unqualified') fail('migration_refused', 'unqualified authority cannot migrate implicitly');
    const intents = this.#intents(flowId, head.authorityRevision);
    const finalIntent = intents.find(intent => ['scope.enroll', 'scope.advance'].includes(intent.operation));
    if (pending === null) {
      if (!finalIntent || remote === null) fail('external_behind', 'externalized authority has no exact retained store intent/record');
      // This also verifies the immutable receipt still exists in the selected
      // store, rather than accepting an independently reenrolled same anchor.
      return await this.#settleTarget(head, finalIntent.targetAuthorityAnchorSha256,
        await this.#applyIntent(finalIntent));
    }
    if (pending.head.authorityHeadSha256 !== head.authorityHeadSha256) fail('head_changed', 'pending authority head changed');
    // Recover persisted allocation before deriving a next selector. Never adopt
    // a pending owner merely because its digest happens to match the target.
    const allocation = intents.find(intent => intent.operation === 'owner.allocate');
    if (allocation && allocation.phase !== 'acknowledged') {
      const applied = await this.#applyIntent(allocation);
      this.#assertLocalTarget(flowId, head, pending.targetAuthorityAnchorSha256);
      await this.#ackIntent(applied.intent);
      remote = applied.record;
    }
    if (finalIntent) return await this.#settleTarget(head, pending.targetAuthorityAnchorSha256,
      await this.#applyIntent(finalIntent));

    const target = authenticatedSessionAuthorityAnchorFromRestoreAuthority(
      remote?.body.innerAnchor ?? null, head.restoreAuthority,
    );
    if (digest(target) !== pending.targetAuthorityAnchorSha256) fail('target_mismatch', 'remote predecessor cannot derive the exact pending target');
    this.#assertLocalTarget(flowId, head, pending.targetAuthorityAnchorSha256);
    if (remote === null) {
      const intent = this.#prepare(pending, 'scope.enroll', {
        scope: flowId, expectedSelectorSha256: null, anchor: target,
      });
      return await this.#settleTarget(head, pending.targetAuthorityAnchorSha256, await this.#applyIntent(intent));
    }
    const owner = target.restoreAuthority.flow.ownerGenerationSha256;
    if (owner !== remote.body.innerOwnerGenerationSha256) {
      if (remote.body.pendingOwnerSerial === null) {
        const intent = this.#prepare(pending, 'owner.allocate', {
          scope: flowId, expectedSelectorSha256: remote.currentSelectorSha256,
          ownerGenerationSha256: owner,
        });
        const applied = await this.#applyIntent(intent);
        this.#assertLocalTarget(flowId, head, pending.targetAuthorityAnchorSha256);
        await this.#ackIntent(applied.intent);
        remote = applied.record;
      } else {
        const owned = this.#intents(flowId, head.authorityRevision).find(intent => intent.operation === 'owner.allocate');
        if (!owned || owned.phase !== 'acknowledged'
          || owned.receipt.currentRecordSelectorSha256 !== remote.currentSelectorSha256) {
          fail('owner_untracked', 'pending broker owner lacks its exact journal allocation receipt');
        }
      }
      const selected = remote.body.issuedOwners.at(-1);
      if (selected.ownerGenerationSha256 !== owner || selected.disposition !== 'pending'
        || selected.serial !== remote.body.pendingOwnerSerial) {
        fail('owner_mismatch', 'broker pending owner differs from the pending J2 owner');
      }
    } else if (remote.body.pendingOwnerSerial !== null) {
      fail('owner_unexpected', 'unchanged J2 owner cannot consume an unrelated pending allocation');
    }
    this.#assertLocalTarget(flowId, head, pending.targetAuthorityAnchorSha256);
    const intent = this.#prepare(pending, 'scope.advance', {
      scope: flowId, expectedSelectorSha256: remote.currentSelectorSha256, anchor: target,
    });
    return await this.#settleTarget(head, pending.targetAuthorityAnchorSha256, await this.#applyIntent(intent));
  }

  reconcileFlow(flowId) {
    const checked = checkedFlow(flowId);
    return this.#enqueue(async () => {
      await this.#handshake();
      return await this.#reconcileFlow(checked);
    });
  }

  /**
   * Reads an already externally reconciled J2 custody frontier. This is an
   * sampled authority observation only: it neither opens/seals a capsule nor
   * proves possession, private custody, atomic effect authority, or local
   * checkpoint high-water installation.
   */
  readCheckpointHighWater(flowId) {
    const checked = checkedFlow(flowId);
    return this.#enqueue(async () => {
      await this.#handshake();
      const initial = this.#native('readAuthenticatedSessionAuthorityHead', checked);
      if (initial === null) {
        if (this.#native('readPendingAuthenticatedSessionAuthorityExternalization', checked) !== null) {
          fail('head_changed', 'journal authority appeared while reading an unenrolled scope');
        }
        // #readScope intentionally shortcuts an uninitialized store for the
        // enrollment path. An absent local head is different: null is truthful
        // only after an actual broker scope.read response says record:null.
        const remote = (await this.#rpc('scope.read', { scope: checked })).record;
        if (this.#native('readAuthenticatedSessionAuthorityHead', checked) !== null
          || this.#native('readPendingAuthenticatedSessionAuthorityExternalization', checked) !== null) {
          fail('head_changed', 'journal authority changed while reading an unenrolled scope');
        }
        if (remote !== null) fail('external_orphan', 'remote authority scope has no surviving journal head');
        return null;
      }
      const reconciled = await this.#reconcileFlow(checked);
      if (reconciled.status !== 'externalized' || reconciled.authorityRevision !== initial.authorityRevision) {
        fail('head_changed', 'journal authority changed while reconciling its checkpoint frontier');
      }
      const settled = this.#settledReadState(checked);
      const verifiedDigest = VERIFIED_REMOTE_RECORDS.get(reconciled);
      if (typeof verifiedDigest !== 'string') {
        fail('readback_missing', 'reconciled authority has no exact verified remote record');
      }
      const remote = await this.#readScope(checked);
      const fresh = this.#settledReadState(checked, settled.head);
      return this.#projectRemoteCheckpointHighWater(checked, fresh, remote, verifiedDigest);
    });
  }

  async #journalPass(pageLimit, pending = false) {
    let afterFlowId = null;
    let count = 0;
    let pages = 0;
    const scopeSet = new Set();
    do {
      const page = this.#native(pending ? 'listPendingAuthenticatedSessionAuthorityExternalizations'
        : 'listAuthenticatedSessionAuthorityExternalizationScopes', { afterFlowId, limit: pageLimit });
      const keys = pending ? ['schema', 'items', 'nextAfterFlowId'] : ['schema', 'flowIds', 'nextAfterFlowId'];
      const schema = pending ? 'apc-authenticated-session-authority-externalization-page.v1'
        : 'apc-authenticated-session-authority-externalization-scope-page.v1';
      if (!exactKeys(page, keys) || page.schema !== schema
        || !Array.isArray(pending ? page.items : page.flowIds)) fail('inventory_invalid', 'journal authority inventory is invalid');
      const scopes = pending ? page.items.map(item => item.head?.flowId) : page.flowIds;
      count += scopes.length;
      pages += 1;
      if (count > MAX_SCOPES || scopes.length > pageLimit || pages > Math.ceil(MAX_SCOPES / pageLimit) + 1) {
        fail('inventory_overflow', 'journal authority inventory exceeds its bound');
      }
      let previous = afterFlowId;
      for (const scope of scopes) {
        checkedFlow(scope);
        if (previous !== null && scope <= previous) fail('inventory_invalid', 'journal inventory cursor did not advance');
        await this.#reconcileFlow(scope);
        scopeSet.add(scope);
        previous = scope;
      }
      if (page.nextAfterFlowId !== null && (scopes.length === 0 || page.nextAfterFlowId !== previous)) {
        fail('inventory_invalid', 'journal authority next cursor is detached');
      }
      afterFlowId = page.nextAfterFlowId;
    } while (afterFlowId !== null);
    return { count, scopes: scopeSet };
  }

  async #externalPass(pageLimit) {
    if (!this.#initialized) return { count: 0, scopes: new Set(), heads: new Map(), records: new Map() };
    let afterScope = null;
    let snapshotMaxSerial = null;
    const seenSerials = new Set();
    const scopeSet = new Set();
    const heads = new Map();
    const records = new Map();
    let count = 0;
    let pages = 0;
    do {
      const page = await this.#rpc('scope.inventory', { afterScope, limit: pageLimit, snapshotMaxSerial });
      snapshotMaxSerial = page.snapshotMaxSerial;
      count += page.entries.length;
      pages += 1;
      if (count > MAX_SCOPES || pages > Math.ceil(MAX_SCOPES / pageLimit) + 1) fail('inventory_overflow', 'remote authority inventory exceeds its bound');
      for (const entry of page.entries) {
        if (seenSerials.has(entry.serial)) fail('inventory_invalid', 'remote authority inventory repeated a serial');
        seenSerials.add(entry.serial);
        if (scopeSet.has(entry.scope)) fail('inventory_invalid', 'remote authority inventory repeated a scope');
        scopeSet.add(entry.scope);
        const settled = await this.#reconcileFlow(entry.scope);
        const head = this.#native('readAuthenticatedSessionAuthorityHead', entry.scope);
        if (!head || head.authorityRevision !== settled.authorityRevision
          || head.externalization.status !== 'externalized') {
          fail('head_changed', 'local inventory head changed after its remote verification');
        }
        heads.set(entry.scope, head.authorityHeadSha256);
        const verifiedRecord = VERIFIED_REMOTE_RECORDS.get(settled);
        if (!verifiedRecord) fail('readback_missing', 'inventory scope has no source-owned verified remote record');
        records.set(entry.scope, verifiedRecord);
      }
      afterScope = page.nextAfterScope;
    } while (afterScope !== null);
    if (seenSerials.size !== snapshotMaxSerial) fail('inventory_incomplete', 'permanent remote authority inventory is incomplete');
    return { count, scopes: scopeSet, heads, records };
  }

  #assertFinalJournalInventory(remotePass, pageLimit) {
    let afterFlowId = null;
    const seen = new Set();
    // No await: compare the last remotely verified heads to one uninterrupted
    // native local pass. This is not a transaction spanning the remote store.
    do {
      const page = this.#native('listAuthenticatedSessionAuthorityExternalizationScopes', {
        afterFlowId, limit: pageLimit,
      });
      for (const scope of page.flowIds) {
        if (seen.has(scope) || !remotePass.heads.has(scope)) fail('inventory_changed', 'journal scope set changed after remote scan');
        seen.add(scope);
        const head = this.#native('readAuthenticatedSessionAuthorityHead', scope);
        if (!head || head.authorityHeadSha256 !== remotePass.heads.get(scope)
          || head.externalization.status !== 'externalized'
          || this.#intents(scope, head.authorityRevision).some(intent => intent.phase !== 'acknowledged')) {
          fail('head_changed', 'journal authority changed behind the remote inventory cursor');
        }
      }
      afterFlowId = page.nextAfterFlowId;
    } while (afterFlowId !== null);
    if (seen.size !== remotePass.heads.size) fail('inventory_changed', 'journal scope disappeared after remote scan');
  }

  reconcileAll({ pageLimit = 64 } = {}) {
    if (!Number.isSafeInteger(pageLimit) || pageLimit < 1 || pageLimit > 256) fail('page_invalid', 'authority page limit must be between 1 and 256');
    return this.#enqueue(async () => {
      await this.#handshake();
      const pending = await this.#journalPass(pageLimit, true);
      const local = await this.#journalPass(pageLimit);
      const remote = await this.#externalPass(pageLimit);
      const localAgain = await this.#journalPass(pageLimit);
      const remoteAgain = await this.#externalPass(pageLimit);
      const expected = canonicalJson([...local.scopes].sort());
      if ([remote, localAgain, remoteAgain].some(pass => canonicalJson([...pass.scopes].sort()) !== expected)) {
        fail('inventory_changed', 'journal and broker scope sets did not remain equal across complete scans');
      }
      if (this.#initialized) {
        const fresh = await this.#rpc('scope.inventory', { afterScope: null, limit: 1, snapshotMaxSerial: null });
        if (fresh.snapshotMaxSerial !== remoteAgain.count) {
          fail('inventory_changed', 'broker permanent inventory grew during final reconciliation');
        }
      }
      for (const [scope, expectedRecord] of remoteAgain.records) {
        const observed = await this.#readScope(scope);
        if (observed === null || recordDigest(observed) !== expectedRecord) {
          fail('record_changed', 'broker scope changed after its final inventory verification');
        }
      }
      this.#assertFinalJournalInventory(remoteAgain, pageLimit);
      return Object.freeze({
        schema: 'apc-authenticated-session-async-authority-reconciliation-scan.v1',
        pendingReconciled: pending.count, scopesVerified: local.count,
        externalScopesVerified: remote.count, scopesRescanned: localAgain.count,
        externalScopesRescanned: remoteAgain.count,
        asynchronous: true, providerOff: true, productionReady: false,
      });
    });
  }
}

/**
 * Configuration-time identity join for the private ColdFlow owner.  The
 * actor comparison is optional only for older callers which predate the
 * explicit coordinator binding; new asynchronous construction supplies all
 * three identities and therefore cannot substitute a structurally compatible
 * broker under a different actor commitment.
 */
export function asyncAuthenticatedSessionAuthorityExternalizationDriverMatches(
  driver,
  { journal, store, expectedActorContextSha256 = undefined } = {},
) {
  const identity = DRIVER_IDENTITIES.get(driver);
  return Boolean(identity && identity.journal === journal && identity.store === store
    && (expectedActorContextSha256 === undefined
      || identity.expectedActorContextSha256 === expectedActorContextSha256));
}
