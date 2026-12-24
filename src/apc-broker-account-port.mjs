// Private account destinations retain the same pinned element and reviewed
// document across RPCs. Payloads and review redactions cross IPC encrypted;
// opaque pins are bounded, expiring, single-delivery capabilities. As elsewhere
// in APC, this is not isolation from hostile processes running as this OS user.
import { createHash, randomUUID } from 'node:crypto';
import { captureRecipient, createCaptureRecipient, sealCapture, privateCaptureRefusal, throwPrivateCaptureRefusal } from './apc-broker-sealed-capture.mjs';

const fail = () => { throw Object.assign(new Error('Private account destination refused.'), { code: 'broker_account_target_refused' }); };
export const brokerPolicyRevision = settings => createHash('sha256').update(JSON.stringify(settings.broker)).digest('hex');
const recipientView = key => ({ recipient: key.recipient, binding: key.binding });

const furtherPass = autofill => [autofill?.cardDone, autofill?.billingDone].some(list => Array.isArray(list) && list.length > 0);
export function createAccountBrokerTargets({ run, getPage, pinTarget, pinAutofill, readPolicy, beforeWrite, afterWrite, clock = Date.now }) {
  const rows = new Map();
  let closed = false;
  async function dispose(row) {
    if (!row || row.disposed) return;
    row.disposed = true;
    // Keep a cancelled in-flight delivery discoverable until it settles, so
    // repeated disposal cannot acknowledge closure while its write still runs.
    if (!row.settled) rows.delete(row.id);
    row.redactions.dispose(); row.delivery.dispose();
    await row.target.dispose();
  }
  function valid(row) {
    if (closed || !row || row.disposed || rows.get(row.id) !== row || row.expiresAt <= clock()
      || row.policy !== readPolicy() || row.page !== getPage(row.identityId)) fail();
  }
  const sweep = () => {
    for (const row of rows.values()) if (row.expiresAt <= clock()) void dispose(row).catch(() => {});
  };
  const timer = setInterval(sweep, 1_000); timer.unref?.();
  return {
    async handle(command) {
      if (closed) fail();
      sweep();
      const identityId = command.identityId;
      if (command.op === 'privateTargetDispose') {
        const row = rows.get(command.targetId);
        if (row && row.identityId !== identityId) fail();
        await dispose(row);
        await row?.settled;
        return { ok: true };
      }
      return run(identityId, {}, async () => {
        if (command.op === 'privateTargetPin' || command.op === 'privateAutofillPin') {
          if (closed || rows.size >= 128 || command.policy !== readPolicy()) fail();
          if (command.op === 'privateAutofillPin' && (typeof pinAutofill !== 'function'
            || command.autofill?.origin !== command.target?.origin || command.target?.selector !== ':personal-autofill')) fail();
          const page = getPage(identityId);
          if (!page) fail();
          let target;
          try { target = command.op === 'privateAutofillPin' ? await pinAutofill(page, command.autofill) : await pinTarget(page, command.target); }
          catch (error) {
            // (STRIPECARD01431, the second review's MUST 1: a FURTHER pass of a card fill (it says what the earlier passes
            // wrote) that finds no box left to plan: said as that, by one fixed word, so the fill's answer is the earlier
            // pass's. Every other refusal, and a first pass with nothing to plan, leaves this process as before.)
            // (Round 3: also where the only boxes were contact boxes of a card frame: the names of those boxes cross.)
            if (command.op === 'privateAutofillPin' && error?.code === 'apc_broker_autofill_mapping_missing' && Array.isArray(error.leftContact) && error.leftContact.length) return { ok: true, nothingToPlan: true, leftContact: error.leftContact };
            if (command.op === 'privateAutofillPin' && error?.code === 'apc_broker_autofill_mapping_missing' && furtherPass(command.autofill)) {
              // (what the planner saw standing empty crosses with it: names of parts only)
              return { ok: true, nothingToPlan: true, ...(Array.isArray(error.unplacedBilling) ? { unplacedBilling: error.unplacedBilling } : {}) };
            }
            throw error;
          }
          let row;
          try {
            await target.validate();
            if (closed || rows.size >= 128 || page !== getPage(identityId) || command.policy !== readPolicy()) fail();
            const id = randomUUID();
            const scope = { identityId, origin: command.target.origin, selector: command.target.selector, targetId: id };
            row = { id, identityId, page, target, policy: command.policy, expiresAt: clock() + 240_000,
              redactions: createCaptureRecipient({ ...scope, purpose: 'review-redactions' }),
              delivery: createCaptureRecipient({ ...scope, purpose: 'delivery' }), review: null, reviewed: false };
            rows.set(id, row);
            return { ok: true, targetId: id, redactions: recipientView(row.redactions), delivery: recipientView(row.delivery),
              // (FRICTION23, the non-author review's F4: the billing notes of the plan cross with it, so a required
              // billing box left empty and a part two boxes ask for are said on this lane too. Names of parts only.)
              ...(command.op === 'privateAutofillPin' ? { plan: target.plan,
                // (STRIPECARD01431: the frames the fill found itself cross with the plan, by selector and origin; no value.)
                ...(target.foundFrames ? { foundFrames: target.foundFrames } : {}),
                ...(target.unplacedBilling ? { unplacedBilling: target.unplacedBilling } : {}),
                ...(target.billingRequired ? { billingRequired: target.billingRequired } : {}),
                ...(target.leftContact ? { leftContact: target.leftContact } : {}) } : {}) };
          } catch { if (row) await dispose(row); else await target.dispose(); fail(); }
        }
        const row = rows.get(command.targetId);
        if (row?.identityId !== identityId) fail();
        valid(row);
        try {
          if (command.op === 'privateTargetValidate') {
            await row.target.validate(); valid(row);
            return { ok: true };
          }
          if (command.op === 'privateTargetReview') {
            if (row.reviewed) fail();
            row.reviewed = true;
            let redactValues = [];
            try {
              if (command.sealed) redactValues = JSON.parse(row.redactions.open(command.sealed));
              if (!Array.isArray(redactValues) || redactValues.length > 64
                || redactValues.some(value => typeof value !== 'string' || !value.length)) fail();
              row.review = await row.target.captureReview({ redactValues, includePaymentField: command.includePaymentField === true });
            } finally { row.redactions.dispose(); redactValues = null; }
            valid(row);
            return { ok: true, pageText: row.review.pageText, documentText: row.review.documentText,
              documentFingerprint: row.review.documentFingerprint, ruleEvidence: row.review.ruleEvidence };
          }
          if (command.op === 'privateTargetReviewValidate') {
            if (!row.review) fail();
            if (command.readReviewText === true) {
              const pageText = row.review.getPageText ? await row.review.getPageText() : row.review.pageText;
              valid(row); return { ok: true, pageText };
            }
            row.reviewText = command.reviewText === true;
            await row.review.validate({ reviewText: row.reviewText }); valid(row);
            return { ok: true };
          }
          if (command.op === 'privateTargetWrite') {
            // Any admitted delivery is consumed even when decrypt/validation
            // fails. It is never automatically replayed after an RPC timeout.
            let value;
            let settle;
            row.settled = new Promise(resolve => { settle = resolve; });
            try {
              await row.target.validate();
              if (row.review) await row.review.validate({ reviewText: row.reviewText === true });
              valid(row);
              const payload = JSON.parse(row.delivery.open(command.sealed));
              if (!payload || typeof payload.value !== 'string' || typeof payload.guardSecret !== 'boolean') fail();
              // FRICTION23 D9: which boxes are masked in page reads once written (one box: true; an autofill plan: true or
              // false a row), as the owner process decided it from the entries (maskBox below). Value-free; anything else,
              // and a target that cannot mask its box, is refused with nothing written.
              if (payload.masked !== undefined) {
                if ((payload.masked !== true && !(Array.isArray(payload.masked) && payload.masked.length <= 512 && payload.masked.every(item => typeof item === 'boolean')))
                  || typeof row.target.maskBox !== 'function') fail();
                row.target.maskBox(payload.masked);
              }
              // OFFFILL1112 Part 2(b): a template says where it goes (the start of the body; value-free). Its read-back
              // runs here, beside the value, and one word crosses back.
              if (payload.place !== undefined && payload.place !== 'start') fail();
              const template = payload.place === 'start';
              value = payload.value; payload.value = null;
              const guardToken = await beforeWrite?.(identityId, { secret: payload.guardSecret });
              let written = false, started = false, targetResult = null;
              try {
                targetResult = await row.target.write(value, { beforeWrite: () => { valid(row); started = true; return payload.guardSecret; }, ...(template ? { place: 'start' } : {}) });
                written = true;
              } finally { await afterWrite?.(identityId, guardToken, { ok: written, noted: started, ...(started && !written ? { outcome: 'unknown' } : {}) }); }
              let checked = null;
              if (template) { try { checked = await row.target.readBack?.(value, { kind: 'prefix' }) ?? null; } catch { checked = null; } }
              return { ok: true, written: true, secretExposed: false,
                ...(targetResult && typeof targetResult === 'object' ? { autofillResult: targetResult } : {}),
                ...(['exact', 'different', 'lost'].includes(checked) ? { checked } : {}) };
            } finally {
              value = null;
              try { await dispose(row); }
              finally { rows.delete(row.id); settle(); }
            }
          }
          fail();
        } catch { await dispose(row); fail(); }
      });
    },
    async dispose() {
      closed = true;
      clearInterval(timer);
      await Promise.allSettled([...rows.values()].map(async row => { await dispose(row); await row.settled; }));
    },
  };
}

// FRICTION23 (the non-author review's F4): the plan's billing notes as the account process gave them, kept only in their
// exact value-free shape (a part's name and one of two reasons; a planned row's format): anything else is dropped.
const BILLING_NOTE_PARTS = Object.freeze(['address', 'street address', 'address line 1', 'address line 2', 'city', 'state', 'postal code', 'country']);
// STRIPECARD01431: the frames the account process found for a card no frame was named for, kept only in their exact shape.
// (An origin a named frame may have: https, or a local fixture's http, as personalOriginOf reads it. A found frame of any
// other shape is refused whole, never dropped: a fill must not go on without the gate being told the frame's origin.)
const FOUND_FRAME_ORIGIN = /^(?:https:\/\/[a-z0-9.\-:[\]]{1,255}|http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?)$/u;
function foundFramesOf(pinned) {
  const rows = Array.isArray(pinned?.foundFrames) ? pinned.foundFrames.filter(row => row && typeof row === 'object'
    && typeof row.selector === 'string' && row.selector.length > 0 && row.selector.length <= 4096 && typeof row.origin === 'string' && FOUND_FRAME_ORIGIN.test(row.origin))
    .map(row => Object.freeze({ selector: row.selector, origin: row.origin })) : [];
  if (Array.isArray(pinned?.foundFrames) && (pinned.foundFrames.length > 8 || rows.length !== pinned.foundFrames.length)) return null;
  return rows.length ? { foundFrames: Object.freeze(rows) } : {};
}
function billingNotes(pinned) {
  const unplaced = Array.isArray(pinned?.unplacedBilling) ? pinned.unplacedBilling.slice(0, 8).filter(row => row && typeof row === 'object'
    && BILLING_NOTE_PARTS.includes(row.part) && ['ambiguous', 'custom_list', 'no_billing_address', 'not_billing_set'].includes(row.why)).map(row => Object.freeze({ part: row.part, why: row.why })) : [];
  const required = Array.isArray(pinned?.billingRequired) ? pinned.billingRequired.slice(0, 8).filter(format => typeof format === 'string' && /^billing-[a-z0-9-]{1,24}$/u.test(format)) : [];
  // (Round 2: the contact boxes of a card frame the fill left empty: 'email', 'phone', nothing else.)
  const contact = Array.isArray(pinned?.leftContact) ? pinned.leftContact.slice(0, 4).filter(row => row && typeof row === 'object' && ['email', 'phone'].includes(row.part)).map(row => Object.freeze({ part: row.part })) : [];
  return { ...(unplaced.length ? { unplacedBilling: Object.freeze(unplaced) } : {}), ...(required.length ? { billingRequired: Object.freeze(required) } : {}), ...(contact.length ? { leftContact: Object.freeze(contact) } : {}) };
}

export async function privateAccountTarget(target, kernelRequest, policy, { autofill } = {}) {
  const { identityId, origin, selector } = target;
  if (typeof identityId !== 'string' || !identityId.length) fail();
  if (target.frameName !== undefined || (target.frame !== undefined && (!target.frame || typeof target.frame !== 'object' || Array.isArray(target.frame)
    || Object.keys(target.frame).some(key => !['selector', 'origin'].includes(key)) || typeof target.frame.selector !== 'string' || typeof target.frame.origin !== 'string'))) fail();
  const pinned = await kernelRequest({ op: autofill ? 'privateAutofillPin' : 'privateTargetPin', identityId,
    target: { origin, selector, ...(target.frame ? {frame: {...target.frame}} : {}) }, policy, ...(autofill ? { autofill } : {}) });
  // (A further pass with nothing left to plan: the port's own word for it, as on the warm page. No target is pinned.)
  if (autofill && (furtherPass(autofill) || billingNotes(pinned).leftContact !== undefined) && pinned?.ok === true && pinned.nothingToPlan === true && pinned.targetId === undefined) {
    throw Object.assign(new Error('personal autofill has no recognized targets'), { code: 'apc_broker_autofill_mapping_missing', ...billingNotes(pinned) });
  }
  if (pinned?.ok !== true || typeof pinned.targetId !== 'string') fail();
  // (STRIPECARD01431: found frames that are not in their exact shape: the pinned target is given back, and the fill refused.)
  const found = autofill ? foundFramesOf(pinned) : {};
  if (found === null) { await Promise.resolve(kernelRequest({ op: 'privateTargetDispose', identityId, targetId: pinned.targetId })).catch(() => {}); fail(); }
  const scope = { identityId, origin, selector, mode: 'field', targetId: pinned.targetId };
  let disposed = false;
  let writing = null, disposal = null;
  let masked; // FRICTION23 D9: maskBox, sent with the delivery
  let templateChecked = null; // OFFFILL1112 Part 2(b): the template read-back's word
  const request = async (op, extra = {}) => {
    if (disposed) fail();
    const result = await kernelRequest({ op, identityId, targetId: pinned.targetId, ...extra });
    if (disposed || result?.ok !== true) fail();
    return result;
  };
  const sealed = (value, purpose) => {
    const supplied = purpose === 'delivery' ? pinned.delivery : pinned.redactions;
    return sealCapture(value, captureRecipient(supplied?.recipient, supplied?.binding, { ...scope, purpose }));
  };
  return {
    origin,
    ...(autofill ? { plan: pinned.plan, ...billingNotes(pinned), ...found } : {}),
    async validate() { await request('privateTargetValidate'); },
    async captureReview({ redactValues = [], beforeRelease, includePaymentField = false } = {}) {
      if (redactValues.length) beforeRelease?.();
      const result = await request('privateTargetReview', {
        ...(includePaymentField ? {includePaymentField: true} : {}),
        ...(redactValues.length ? {sealed: sealed(JSON.stringify(redactValues), 'review-redactions')} : {}),
      });
      return { pageText: result.pageText, documentText: result.documentText,
        documentFingerprint: result.documentFingerprint, ruleEvidence: result.ruleEvidence,
        getPageText: async () => (await request('privateTargetReviewValidate', { readReviewText: true })).pageText,
        validate: ({ reviewText = false } = {}) => request('privateTargetReviewValidate', { reviewText }) };
    },
    // FRICTION23 D9: the box (for an autofill plan: one true or false a row) masked in page reads once written, for a
    // value the agent may not read; said before write.
    maskBox(rows) { masked = autofill ? (Array.isArray(rows) ? rows.map(item => item === true) : undefined) : true; },
    write(value, { beforeWrite, beforeRelease, place = null } = {}) {
      if (writing || disposed) return Promise.reject(Object.assign(new Error('Private account destination refused.'), { code: 'broker_account_target_refused' }));
      writing = (async () => {
        const guardSecret = (await beforeWrite?.()) !== false;
        await beforeWrite?.();
        // Callback stays in the vault owner process. It cannot be serialized
        // into the account RPC; the fresh decision precedes sealing/handoff.
        beforeRelease?.();
        const payload = sealed(JSON.stringify({ value, guardSecret, ...(masked !== undefined ? { masked } : {}), ...(place === 'start' ? { place: 'start' } : {}) }), 'delivery');
        const done = await request('privateTargetWrite', { sealed: payload });
        if (place === 'start' && ['exact', 'different', 'lost'].includes(done.checked)) templateChecked = done.checked;
        if (done.autofillResult && typeof done.autofillResult === 'object') return done.autofillResult;
      })();
      return writing;
    },
    // OFFFILL1112 Part 2(b): a template's read-back ran in the account process, beside the value; this is its one word.
    // Any other write has no read-back on this lane, as before.
    readBack: async (value, { kind = null } = {}) => (kind === 'prefix' ? templateChecked : null),
    dispose() {
      if (disposed) return disposal;
      disposed = true;
      disposal = (async () => {
        const revocation = kernelRequest({ op: 'privateTargetDispose', identityId, targetId: pinned.targetId });
        const results = await Promise.allSettled([revocation, writing]);
        if (results[0].status !== 'fulfilled' || results[0].value?.ok !== true) fail();
      })();
      return disposal;
    },
  };
}

// Discovery pins exact elements in the account process. Only short-lived
// capability IDs cross to the owner; only sealed payloads cross back on read.
export function createAccountBrokerSources({ run, getPage, discoverSources, clock = Date.now }) {
  const rows = new Map();
  let closed = false;
  const dispose = async row => {
    if (!row || row.disposed) return;
    row.disposed = true; rows.delete(row.id);
    await row.target.dispose();
  };
  const sweep = () => {
    for (const row of rows.values()) if (row.expiresAt <= clock()) void dispose(row).catch(() => {});
  };
  const timer = setInterval(sweep, 1_000); timer.unref?.();
  return {
    async handle(command) {
      if (closed) fail();
      sweep();
      const { identityId } = command;
      if (command.op === 'privateSourceDispose') {
        const row = rows.get(command.sourceId);
        if (row && row.identityId !== identityId) fail();
        await dispose(row); return { ok: true };
      }
      return run(identityId, {}, async () => {
        if (closed) fail();
        if (command.op === 'privateSourceDiscover') {
          if (rows.size >= 128) fail();
          const page = getPage(identityId);
          if (!page) fail();
          const found = await discoverSources(page, command.source);
          try {
            if (closed || page !== getPage(identityId) || found.length > 32 || rows.size + found.length > 128) fail();
            const sources = found.map(item => {
              const id = randomUUID(), expiresAt = clock() + 60_000;
              rows.set(id, { ...item, id, identityId, page, expiresAt });
              return { sourceId: id, origin: item.origin, sensitiveKind: item.sensitiveKind };
            });
            return { ok: true, sources, ...(found.complete === false ? { complete: false } : {}) };
          } catch { await Promise.allSettled(found.map(item => item.target.dispose())); fail(); }
        }
        const row = rows.get(command.sourceId);
        if (!row || row.identityId !== identityId || row.page !== getPage(identityId) || row.expiresAt <= clock()) fail();
        if (command.op !== 'privateSourceRead') fail();
        rows.delete(row.id); // Reserve before any await; captures are one-use.
        try {
          const recipient = captureRecipient(command.recipient, command.binding, {
            identityId, origin: row.origin, selector: row.id, mode: 'field',
          });
          const value = await row.target.read({ mode: 'field' });
          if (closed || row.disposed || row.page !== getPage(identityId) || row.expiresAt <= clock()) fail();
          return { ok: true, sealed: sealCapture(value, recipient), secretExposed: false };
        } catch (error) { return { ok: false, ...privateCaptureRefusal(error) }; }
        finally { await dispose(row); }
      });
    },
    async dispose() {
      closed = true; clearInterval(timer);
      await Promise.allSettled([...rows.values()].map(dispose));
    },
  };
}

export async function discoverAccountSources(source, kernelRequest) {
  const { identityId, origin } = source;
  if (typeof identityId !== 'string' || !identityId.length || source.frame !== undefined || source.frameName !== undefined) fail();
  const result = await kernelRequest({ op: 'privateSourceDiscover', identityId, source: { origin } });
  if (result?.ok !== true || !Array.isArray(result.sources) || result.sources.length > 32) fail();
  const sources = result.sources.map(row => {
    let disposed = false;
    return { sensitiveKind: row.sensitiveKind, origin: row.origin, target: {
      async read({ mode = 'field' } = {}) {
        if (disposed || mode !== 'field') fail();
        const recipient = createCaptureRecipient({ identityId, origin, selector: row.sourceId });
        try {
          const captured = await kernelRequest({ op: 'privateSourceRead', identityId, sourceId: row.sourceId,
            recipient: recipient.recipient, binding: recipient.binding });
          if (disposed) throwPrivateCaptureRefusal();
          if (captured?.ok !== true) throwPrivateCaptureRefusal(captured);
          return recipient.open(captured.sealed);
        } finally { recipient.dispose(); }
      },
      async dispose() {
        if (disposed) return;
        disposed = true;
        await kernelRequest({ op: 'privateSourceDispose', identityId, sourceId: row.sourceId }).catch(() => {});
      },
    } };
  });
  if (result.complete === false) Object.defineProperty(sources, 'complete', { value: false });
  return sources;
}
