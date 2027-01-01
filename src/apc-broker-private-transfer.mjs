import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { keptKindOf } from './pure/kept-value.mjs';
import { siteLockDecision, siteLockPageDestination } from './apc-broker-site-lock.mjs';
// Private payload custody for the warm owner. Tokens identify RAM-only sessions,
// slots and transactions; receipts never contain captured or resolved values.
// This is an API boundary, not isolation from hostile code running as this OS user.
import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { isHosted } from './apc-hosted.mjs';
import { SENSITIVE_KINDS } from './apc-sensitive-kinds.mjs';
import { brokerDenialDetails, withBrokerDenial, brokerSafeError } from './apc-broker-copy-stage-denial.mjs';
import { agentEvalUntypedRefusal } from './apc-broker-blind-fill-guard.mjs';
import { agentPageReading, assessPersonalTierOne, fillMasksBox, fillMayMaskBox, isAddressLikeSource, isCardBillingSource, isWalletSource, pinnedCardSource } from './apc-broker-personal-policy.mjs';
import { assertBrokerEntrySite, BrokerReferenceError, brokerReservedField, brokerVaultFieldsSource, brokerVaultSource, brokerSavedOrigin, brokerSite, sameBrokerSite, brokerChoiceRefusal, brokerNotStuckReply, brokerNotKeptReply } from './apc-broker-site.mjs';
import { CARD_EXPIRY, personalFieldChoices, personalFieldMeaning, personalSelectMeaning } from './apc-broker-personal.mjs';
import { billingAddressCountryCode, billingAddressPart, billingBoxPart } from './pure/billing-address-split.mjs';
import { parseTotpSeed, totpCode, totpSeedFieldOf, secondsRemaining } from './apc-broker-totp.mjs';
import { OAUTH_PROVIDER_DESCRIPTORS, providerForOrigin } from './apc-broker-identities.mjs';
import { TOTP_SEED_DERIVE } from './apc-totp-custody.mjs';
import { assessBrokerTierOne, brokerApprovalDestination, brokerReviewerInput, brokerRememberCandidate, brokerHumanOnlyReason, defaultSobrietySettings, HUMAN_ONLY_ESCALATIONS,
  validSobrietySettings } from './apc-broker-sobriety.mjs';

// FRICTION01431 (item 6): where a privately stored value may land. Everything the store accepted before stays accepted (the
// site-binding relation, sameBrokerSite: http://app.localhost:3000 stores into an entry for http://localhost:3000, and an
// entry saved with no port takes a value from its own host on any port). It also accepts a sibling host of the same
// registrable domain (brokerSite); for local services and IP literals the port must then match as well, since the port
// identifies the service. Kept here, not in apc-broker-site.mjs: that module ships in the desktop client, whose closed
// list pins its bytes, and the store's relation is the broker's alone.
const storeLocalHost = host => {
  const name = host.replace(/\.$/u, '');
  return name === 'localhost' || name.endsWith('.localhost') || name.startsWith('[') || /^\d+\.\d+\.\d+\.\d+$/u.test(name);
};
// brokerSite reads a scheme-less saved host (a legacy record) as https; read it the same way for its port.
const storeUrl = value => { try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//iu.test(value) ? value : `https://${value}`); } catch { return null; } };
export function sameBrokerStoreSite(savedUrl, sourceUrl) {
  if (sameBrokerSite(savedUrl, sourceUrl)) return true;
  const site = brokerSite(savedUrl);
  if (!site || site !== brokerSite(sourceUrl)) return false;
  const saved = storeUrl(savedUrl), source = storeUrl(sourceUrl);
  if (!saved || !source) return false;
  return !(storeLocalHost(saved.hostname) || storeLocalHost(source.hostname)) || saved.port === source.port;
}

const fail = code => { throw Object.assign(new Error(code), { code, ...brokerDenialDetails(code) }); };
// CARDPOPUP1017: a program
// that runs the engine for a model (a host) can put its own question to its person before a saved card is used. It starts
// the session with APC_CARD_APPROVAL=host and a secret of its own in APC_CARD_APPROVAL_TOKEN (64 lowercase hex characters).
// In such a session every saved-card fill waits at this gate whatever the person's payment setting says (their PIN
// settings stay as they are), nothing is announced for Relay, and the wait ends only when the host vouches for that ONE
// transfer with a proof made from its secret (brokerTransferComplete's relayApproved). The model never holds the secret,
// so no operation or argument of its own approves. Unset, nothing here changes anything.
// (As everywhere in this file, an API boundary: a model that can run programs as this OS user, a terminal beside the host,
// can start the engine without the switch or read what the host keeps. The host's own controls stand there, not this.)
const hostCardMac = (key, purpose, text = '') => createHmac('sha256', key).update(`apc-card-approval/${purpose}/v1\n${text}`).digest('hex');
export function hostCardApprovalFrom(env = process.env) {
  if (env?.APC_CARD_APPROVAL !== 'host') return null;
  const token = env.APC_CARD_APPROVAL_TOKEN;
  // A missing or malformed secret still holds every card (nothing can vouch): it never falls back to "no host".
  return Object.freeze({ key: typeof token === 'string' && /^[a-f0-9]{64}$/u.test(token) ? Buffer.from(token, 'utf8') : null });
}
// What a host sends for one transfer once its person has said yes, and what it compares a session's `key` with.
export const hostCardApprovalProof = (token, transferId) => hostCardMac(Buffer.from(String(token), 'utf8'), 'yes', String(transferId));
export const hostCardApprovalKeyName = token => hostCardMac(Buffer.from(String(token), 'utf8'), 'session');
const HOST_CARD_HOLD_MS = 360_000; // longer than a chat's own approval wait (Hermes: 300 s), so a late yes still finds its transfer
const HOST_CARD_PURCHASE_MS = 300_000; // one yes is one purchase: the card's other boxes on that site, for five minutes
// (The command line prints a refusal's message and next, not its action: the message alone has to say the whole step.)
const HOST_CARD_MESSAGE = 'Nothing was filled. A saved card is used here only after your user says yes. Call brokerTransferComplete with this transferSession and transferId: your user is asked in the chat then (not in Relay). Never approve it yourself; if they say no, stop.';
const HOST_CARD_ACTION = 'Call brokerTransferComplete with this transferSession and transferId; your user is asked in the chat.';
// A card held for a host's own question is not answered in Relay: its reply keeps this next step where the fixed guidance
// for the code would send the person to Relay (applied wherever a reply is given that guidance: here and in the owner).
export const hostCardWords = reply => (reply?.ok === false && reply.approvalBy === 'host' && reply.code === 'broker_relay_required'
  ? { ...reply, action: HOST_CARD_ACTION } : reply);
const MAX_BYTES = 65_536;
const SESSION_MS = 30 * 60_000;
const SLOT_MS = 300_000;
const CHECK_MS = 60_000;
const safeOrigin = value => {
  try {
    const origin = brokerSavedOrigin(value);
    if (origin !== value || !brokerSite(value)) fail('broker_destination_invalid');
    return origin;
  } catch { fail('broker_destination_invalid'); }
};
const bounded = (value, max = 512) => {
  if (typeof value !== 'string' || !value.length || value.length > max) fail('broker_transfer_invalid');
  return value;
};
const wipe = row => { row.bytes?.fill(0); row.bytes = null; };
// LINKTRAPS (2 Dec 2026): whether a private fill types a secret, by the owner's own rule (owner.mjs vaultFieldIsSecret):
// a card or bank account, a captured field, a protected field or the password; never the username. Only a secret's fill
// is refused before typing on a document an agent's eval ran on (the guard tracks only secrets after a fill).
// SELECTFILL01431 (ruling 1): a value the agent may not read (a card's number or code, a password, anything this module
// calls a secret) is never chosen from a page's own custom list. A value the agent may read from the Broker (an address's
// parts; a card's holder, expiry and billing address) may be: a page that draws its own month and year lists is filled.
const neverIntoCustomList = (entry, field) => agentPageReading(entry, field) !== 'plain' && privateFieldIsSecret(entry, field);
// SELECTFILL01431 (ruling 9): a card that saves its expiry as a month and a year, asked for its one-box expiry (field
// "expiry", as the personal fill composes it): the two saved labels, month then year. Null for every other field.
const composedExpiry = (entry, field) => {
  if (entry?.type !== 'card' || !Array.isArray(entry.fields) || personalFieldMeaning('card', field) !== CARD_EXPIRY
    || entry.fields.some(row => row?.label === field)) return null;
  const chosen = personalFieldChoices('card', entry.fields, entry.confirmedFields);
  return !chosen.has(CARD_EXPIRY) && chosen.has('expiry month') && chosen.has('expiry year') ? [chosen.get('expiry month'), chosen.get('expiry year')] : null;
};
// (Month and year as one, in the box's shape; the shapes are the personal fill's own, src/apc-broker-autofill-port.mjs.)
const composeExpiry = (month, year, pattern) => {
  const mm = `${month ?? ''}`.trim().padStart(2, '0'), yy = `${year ?? ''}`.trim();
  if (!/^(?:0[1-9]|1[0-2])$/u.test(mm) || !/^(?:\d{2}|\d{4})$/u.test(yy)) return null;
  const long = ['MM/YYYY', 'MMYYYY'].includes(pattern);
  return mm + (['MMYY', 'MMYYYY'].includes(pattern) ? '' : '/') + (long ? (yy.length === 2 ? `20${yy}` : yy) : yy.slice(-2));
};
// OFFFILL1112 Part 2(b) (ruling 124): brokerPrivateFill's template form. `parts` in place of `field`: plain text and
// { field } items of the ONE entry the command names, written as one text at the start of an editable body. An item
// that carries anything but `field` (another entry's id, say) is refused whole, before anything is read or written.
const TEMPLATE_MAX_PARTS = 64, TEMPLATE_MAX_TEXT = 8_000;
const templateOf = command => {
  const { parts } = command;
  const plain = item => item !== null && typeof item === 'object' && Object.getPrototypeOf(item) === Object.prototype;
  if (command.field !== undefined || !Array.isArray(parts) || parts.length === 0 || parts.length > TEMPLATE_MAX_PARTS) fail('broker_private_payload_invalid');
  let text = 0;
  const items = parts.map(item => {
    if (typeof item === 'string') {
      text += item.length;
      // (Plain text only: line breaks and tabs, no other control character.)
      if (text > TEMPLATE_MAX_TEXT || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(item)) fail('broker_private_payload_invalid');
      return item.replace(/\r\n?/gu, '\n');
    }
    if (!plain(item) || Object.keys(item).length !== 1 || typeof item.field !== 'string' || item.field === '' || item.field.length > 64) fail('broker_private_payload_invalid');
    return { field: item.field };
  });
  const order = items.filter(item => typeof item !== 'string').map(item => item.field);
  if (order.length === 0) fail('broker_private_payload_invalid');
  return { items, order, fields: [...new Set(order)],
    // What the reply shows: the literal text, each saved value as its field's name in braces.
    shown: items.map(item => (typeof item === 'string' ? item : `{${item.field}}`)).join('') };
};
// (The person's request names every field a template writes: "Fields: UserName, Password" beside the saved entry.)
const templateFieldsOf = destination => (Array.isArray(destination?.fields) && destination.fields.length > 0 && destination.fields.every(item => typeof item === 'string')
  ? { fields: destination.fields.slice(0, 64) } : {});
const privateFieldIsSecret = (entry, field) => {
  if (entry?.type === 'card' || entry?.type === 'bank-account') return true;
  const row = Array.isArray(entry?.fields) ? entry.fields.find(item => item?.label === field) : null;
  if (!row) return true;
  if (entry.capturedFields?.includes?.(field) || row.captured === true) return true;
  if (field === 'UserName') return false;
  return row.protected === true || field === 'Password';
};

// With binding ON, Off skips agent-entry adoption only on its exact saved origin.
// Existing user-entry human gates still use the relay. Only vault descriptors from
// the owner supply provenance; caller fields do not enter this projection.
// Do not persist adoption or let this exception authorize another origin.
function offDestination(destination, evidence) {
  const sources = destination.sources ?? (destination.source ? [destination.source] : []);
  const targets = evidence?.targets;
  if (!sources.some(source => source.agentOrigin === true)) return { destination };
  if (!Array.isArray(targets) || targets.length !== sources.length
    || (destination.fieldCount !== undefined && destination.fieldCount !== sources.length)) {
    return { denied: 'broker_review_context_unavailable' };
  }
  for (let index = 0; index < sources.length; index++) {
    const source = sources[index];
    if (source.agentOrigin !== true) continue;
    const origin = source.kind === 'vault' && brokerSavedOrigin(source.origin);
    const target = targets[index];
    if (!origin || destination.origin !== origin || target?.origin !== origin || target?.topOrigin !== origin
      || (Array.isArray(target?.forms) && target.forms.some(form => form?.origin !== origin))) return { denied: 'broker_origin_mismatch' };
    if (!Array.isArray(target.forms) || (!target.forms.length && target.formless !== true)) {
      return { denied: 'broker_review_context_unavailable' };
    }
  }
  const projected = sources.map(source => source.agentOrigin === true
    ? { ...source, agentOrigin: false, adoptedOrigin: source.origin, allowedRelationships: [] } : source);
  return { destination: { ...destination, ...(destination.sources ? { sources: projected } : { source: projected[0] }) } };
}

// Policy projection only: the original owner-derived descriptor remains intact
// for every reviewer and person prompt. Binding OFF makes provenance informational.
function releaseDestination(destination, siteBinding) {
  if (siteBinding) return destination;
  const sources = destination.sources ?? (destination.source ? [destination.source] : []);
  // Binding OFF: an agent-origin or adopted entry gets the release a person-created entry gets.
  const projected = sources.map(source => {
    if (source.agentOrigin !== true && source.adoptedOrigin === undefined) return source;
    const { adoptedOrigin, ...rest } = source;
    return { ...rest, agentOrigin: false };
  });
  return { ...destination, ...(destination.sources ? { sources: projected } : destination.source ? { source: projected[0] } : {}) };
}

// FRICTION23: the refusal of a card's billing address that gives no part for the pinned box; its next step sends the agent
// to the card's values only where the agent may read them (the first review's N3).
const billingUnsplitReply = readable => ({ ...withBrokerDenial({ ok: false, code: 'broker_billing_address_unsplit', outcome: 'not_sent', retrySafe: false, secretExposed: false }),
  ...(readable ? {} : { action: 'This card\'s billing address is not one the agent may read (the card is locked to its site, or hidden): this box is for your user to type.' }) });

export function totpOriginAllowed(savedUrl, destinationUrl) {
  const saved = brokerSavedOrigin(savedUrl), destination = brokerSavedOrigin(destinationUrl);
  if (!saved || !destination) return false;
  if (saved === destination) return true;
  const savedProvider = providerForOrigin(saved);
  const descriptor = savedProvider ? OAUTH_PROVIDER_DESCRIPTORS[savedProvider] : null;
  return descriptor?.loginOrigins?.includes(destination) === true;
}

export function createPrivateBrokerTransfers({ pinTarget, pinSource = pinTarget, discoverSources, getVault,
  paymentMode = () => 'legacy', paymentApprovals = () => [], rememberPayment, paymentReceivers = () => [], rememberReceivers,
  transferMode = () => 'sobriety', siteBinding = () => false, approve = () => ({ allowed: false }),
  review = async () => ({ status: 'indeterminate', reason: 'configuration_required' }),
  sobrietySettings = defaultSobrietySettings,
  pins = () => ({ required: false }),
  verifyRelayPin = () => ({ allowed: false, code: 'broker_pin_unavailable' }),
  noteAnswer = () => {}, // told what came of a question put to a person, once that is fixed (see answered)
  relayWaitMs = 180_000, parkApprovals = false, resume = work => work(), clock = Date.now,
  beforeWrite = () => {}, notePasted = () => {}, notifyRelay = () => {}, purchaseGrantMs = 30 * 60_000,
  noteDelivered = () => {}, // URLSEARCH1112: told of a delivered fill, after its outcome is fixed (see deliver)
  noteHistoryDelivered = () => {}, // History: one durable row for a held transfer delivered after approval
  paymentSiteCheck = () => 'on',
  hostCardApproval = null, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)) } = {}) { // CARDPOPUP1017: null, or hostCardApprovalFrom's answer for a session a host started
  // Distinguish an unknown saved part from a mismatched box. Name only the field, never the value.
  const cardRefusalWords = (reason, sources) => {
    if (!['saved_field_unconfirmed', 'non_credential_field'].includes(reason)) return {};
    let entries = [];
    try { entries = getVault?.()?.list?.().entries ?? []; } catch { entries = []; }
    const named = (Array.isArray(sources) ? sources : []).filter(source => source?.kind === 'vault' && source.type === 'card')
      .map(source => {
        const fields = source.fields ?? [source.field];
        const entry = entries.find(item => item.id === source.entryId);
        if (reason !== 'saved_field_unconfirmed' || !entry) return source;
        const affected = fields.filter(field => !personalFieldMeaning('card', field, entry.confirmedFields));
        return affected.length ? { ...source, fields: affected } : null;
      }).filter(Boolean)
      .map(source => `the card "${entries.find(entry => entry.id === source.entryId)?.title ?? 'the saved card'}" (field "${[source.fields ?? source.field].flat().filter(Boolean).join('", "')}")`);
    if (!named.length && reason === 'saved_field_unconfirmed' && sources.some(source => source.type === 'card' && source.captured)) return {
      message: 'This transfer cannot check the saved card part against the payment box. Nothing was written.',
      next: 'Use brokerPersonalFill for the saved card or brokerPrivateFill for a specific field and its matching box.' };
    if (!named.length) return {};
    if (reason === 'saved_field_unconfirmed') return {
      message: `APC does not recognize that part of ${named.join(', ')}.`,
      next: 'Use a recognized field of the saved card. If none matches, report the missing part without guessing. Nothing was written.' };
    return {
      message: `The box is not the one that asks for ${named.join(', ')}: the page's own reading of the box says another thing.`,
      next: 'Name the box that asks for it: describe lists the form\'s boxes; then brokerTransferOpen, and brokerPrivateFill {transferSession, entryId, field, target:{origin, selector}}. Nothing was written.' };
  };
  const policySnapshot = () => {
    const current = sobrietySettings();
    if (!validSobrietySettings(current)) fail('broker_settings_unavailable');
    return { sobrietyPolicy: current.sobrietyPolicy, sobrietyEscalation: current.sobrietyEscalation };
  };
  const samePolicy = row => JSON.stringify(policySnapshot()) === JSON.stringify(row.sobriety);
  const checkSiteLocks = (destination, evidence) => {
    const sources = destination.sources ?? (destination.source ? [destination.source] : []);
    const vault = sources.some(source => source.kind === 'vault') ? getVault?.() : null;
    for (const [index, source] of sources.entries()) {
      if (source.kind !== 'vault') continue;
      const entry = vault?.isOpen ? vault.list().entries.find(row => row.id === source.entryId) : source;
      // The lock intersects each release route's existing global binding policy.
      const current = entry ?? source;
      siteLockDecision(current, siteLockPageDestination(destination.origin, evidence?.targets?.[index]));
    }
  };
  const refreshSiteLocks = async (destination, evidence) => {
    const sources = destination.sources ?? (destination.source ? [destination.source] : []);
    // Only locked entries need a fresh vault read; unlocked entries keep main's in-memory behaviour.
    if (sources.some(source => source.kind === 'vault')) {
      const vault = getVault?.();
      const listed = vault?.isOpen ? vault.list().entries : [];
      const locked = sources.some(source => source.kind === 'vault'
        && (source.siteLocked === true || listed.some(row => row.id === source.entryId && row.siteLocked === true)));
      if (locked && (await vault.refresh?.())?.unreadable) fail('broker_locked');
    }
    checkSiteLocks(destination, evidence);
  };
  const hostHolds = hostCardApproval !== null && typeof hostCardApproval === 'object';
  // A TOTP code is a one-period capability. Once a release starts, reserve its
  // period before typing so an ambiguous browser write can never be retried with
  // the same code. This map is intentionally process-local and contains no code.
  const totpPeriodsTyped = new Set();
  // Where a login's password was typed last, and when: its own one-time code may follow it there, and nowhere else.
  const passwordTypedAt = new Map();
  const codeMayFollow = (entryId, origin) => { const typed = passwordTypedAt.get(entryId); return typed !== undefined && typed.origin === origin && clock() - typed.at <= 10 * 60_000; };
  const hostKey = hostHolds && Buffer.isBuffer(hostCardApproval.key) ? hostCardApproval.key : null;
  const paymentModeFor = destination => {
    const sources = destination.sources ?? [destination.source];
    if (destination.action !== 'fill' || !sources.some(isWalletSource)) return null;
    // AGENTPAYS01431 (the owner, 4 Dec 2026: "by default, I don't want to do the relay. No relay by default."): on the
    // person's own machine an unset setting is 'off', the agent pays. The hosted service keeps its own rule (legacy).
    const mode = paymentMode() ?? (isHosted() ? 'legacy' : 'off');
    if (!['legacy', 'off', 'ask', 'remember', 'pin'].includes(mode)) fail('broker_settings_unavailable');
    // CARDPOPUP1017: a host that asks its own person makes every card fill wait for one yes ('ask'). A PIN the person
    // chose for payments (pin, remember) is theirs and stays: the host's yes never replaces it.
    return hostHolds && !['pin', 'remember'].includes(mode) ? 'ask' : mode;
  };
  const paymentRemembered = row => {
    const grants = paymentApprovals();
    return row.paymentIds.every(id => grants.some(grant => grant.entryId === id && grant.origin === row.destination.origin
      && row.paymentReceivers.every(receiver => receiver.entryId !== id || grant.frameOrigins?.includes(receiver.origin))));
  };
  // AGENTPAYS01431: "Ask me once" is one approval per purchase: once the person approves a wallet item on a site, its
  // other fields and frames on that site fill without asking for purchaseGrantMs (kept in memory only, never saved).
  const purchaseGrants = new Map();
  const purchaseKey = (id, origin) => `${id}\n${origin}`;
  const purchaseGranted = row => Array.isArray(row.paymentIds) && row.paymentIds.length > 0
    && row.paymentIds.every(id => (purchaseGrants.get(purchaseKey(id, row.destination.origin)) ?? 0) > clock());
  const grantPurchase = row => { for (const id of row.paymentIds ?? []) purchaseGrants.set(purchaseKey(id, row.destination.origin),
    clock() + (hostHolds ? Math.min(purchaseGrantMs, HOST_CARD_PURCHASE_MS) : purchaseGrantMs)); };
  // One purchase, one request: while an 'ask' approval for an item on a site is waiting, every other fill of that item
  // there waits on the SAME request (no second Relay row, no second notification) and goes through once it is approved.
  const purchaseWaits = new Map();
  const waitingPurchase = row => {
    if (!Array.isArray(row.paymentIds) || !row.paymentIds.length) return null;
    const ids = row.paymentIds.map(id => purchaseWaits.get(purchaseKey(id, row.destination.origin)));
    return ids.every(id => id && id === ids[0]) ? ids[0] : null;
  };
  const notified = new Set();
  const tellPerson = (transferId, row) => {
    if (notified.has(transferId)) return;
    notified.add(transferId);
    if (notified.size > 256) notified.delete(notified.values().next().value);
    try { notifyRelay({ transferId, origin: row.destination?.origin ?? null, payment: Array.isArray(row.paymentIds) && row.paymentIds.length > 0 }); }
    catch { /* best-effort: the reply still says to open Relay */ }
  };
  const receiversRemembered = row => {
    const approved = paymentReceivers(row.destination.origin);
    return row.receiverOrigins.every(origin => approved.includes(origin));
  };
  // (FRICTION23, the non-author review's F1: a card's billing address is free of the payment gate and keeps its checks of the
  // box, so what the box says is asked for it in every mode.)
  const captureRowReview = row => row.captureReview?.({
    includePaymentField: (row.paymentMode != null && row.paymentMode !== 'legacy')
      || (row.destination?.sources ?? (row.destination?.source ? [row.destination.source] : [])).some(isCardBillingSource),
  });
  const confirmationOnlyPayment = row => row.paymentWait && ['off', 'ask'].includes(row.paymentMode);
  const waitingForPrivateDecision = row => row.paymentWait ?? (row.mode === 'pin');
  // CARDPOPUP1017: a card wait that a yes alone ends, in a session whose host asks its own person.
  const hostAsks = row => hostHolds && confirmationOnlyPayment(row) === true;
  // What came of a question put to a person about a held transfer, for whoever keeps a record of it: 'yes' (through the
  // Relay, or a host's proof of its own person's yes), 'no_answer' (a question this gate raised ended with none) or
  // 'nobody' (there was no one to ask here). Told after it is fixed and never part of deciding it. Only the kind of
  // thing asked for (a saved payment item is 'card', whatever the payment setting) and the page's site: never a value,
  // a field or an entry. Where a host asks its own person, this gate hears a yes and nothing else: what the host asked
  // and a no it was given never come here, so such a hold that ends unanswered is told of by nobody.
  const answered = (row, answer) => {
    row.personAsked = false;
    row.approvalWasAsked = true;
    try {
      const sources = row.destination?.sources ?? (row.destination?.source ? [row.destination.source] : []);
      const told = noteAnswer({ kind: sources.some(source => isWalletSource(source) || isCardBillingSource(source)) ? 'card' : 'credential', answer, origin: row.destination?.origin ?? null });
      told?.catch?.(() => {});
    } catch { /* a record is not the gate's concern */ }
  };
  // A question that ends with no answer is told of once, where its transfer ends (a wait that runs out ends it).
  const unanswered = row => { if (row.personAsked === true) answered(row, 'no_answer'); };
  // What the host may show its person: the saved title of each card, never a digit of any kind (a title may hold the
  // number's last four, an expiry or a code) and never a character that could reorder or hide text where it is shown.
  const hostCardNames = row => {
    let entries = [];
    try { entries = getVault?.()?.list?.().entries ?? []; } catch { entries = []; }
    return (row.paymentIds ?? []).slice(0, 4).map(id => String(entries.find(entry => entry?.id === id)?.title ?? '')
      .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').replace(/\p{Nd}/gu, '\u2022').replace(/\s+/gu, ' ').trim().slice(0, 64) || 'untitled card');
  };
  const reviewRedactionsFor = (destination, evidence, lockedOnly = false) => {
    const sources = destination.sources ?? (destination.source ? [destination.source] : []);
    const vault = sources.some(source => source.kind === 'vault') ? getVault?.() : null;
    return sources.flatMap((source, index) => source.kind === 'vault'
      && (!lockedOnly || vault?.list?.().entries.some(entry => entry.id === source.entryId && entry.siteLocked === true))
      ? vault?.reviewRedactions?.(source.entryId, siteLockPageDestination(destination.origin, evidence?.targets?.[index])) ?? [] : []);
  };
  // Never echo page/provider exception text, even when an adapter misbehaves.
  const safeReviewReason = value => typeof value === 'string' &&
    (/^inference_http_[1-5][0-9]{2}$/u.test(value) || new Set([
      'configuration_required', 'configuration_invalid', 'environment_override_incomplete',
      'credential_unavailable', 'inference_timeout', 'inference_failed',
      'upstream_mismatch', 'response_invalid', 'response_truncated', 'input_invalid',
      'content_suspicious', 'model_uncertain', 'mcp_sampling_unavailable',
    ]).has(value)) ? value : 'reviewer_unavailable';
  const reasonMessage = reason => reason === 'no_escalation_configured' ? 'No escalation configured.'
    : reason === 'human_required' ? 'This transfer needs your approval, and no human escalation is configured.'
    : reason === 'configuration_required' ? 'No reviewer configured.'
    : reason === 'environment_override_incomplete'
      ? 'An incomplete APC_BROKER_REVIEW_* environment override replaces the saved reviewer chain; set endpoint and model, or unset it.'
    : /^inference_http_[1-5][0-9]{2}$/u.test(reason) ? `Reviewer unreachable: HTTP ${reason.slice(-3)}.`
    : `Release gate refused: ${reason}.`;
  const sessions = new Map();
  // Agent password imports use the same Relay PIN verifier, but no browser
  // transfer row or release permission. A plan approval is one-use and RAM-only.
  const importApprovals = new Map();
  const IMPORT_APPROVAL_MS = 15 * 60_000;
  const importSweep = () => {
    const now = clock();
    for (const [id, row] of importApprovals) if (row.expiresAt <= now || row.used === true) importApprovals.delete(id);
  };
  const importDestination = display => ({ action: 'password-import', importApproval: true,
    file: display?.file ?? 'the selected export', counts: display?.counts ?? {}, sites: display?.sites ?? [],
    ...(Number.isSafeInteger(display?.siteMore) && display.siteMore > 0 ? { siteMore: display.siteMore, siteTotal: display.siteTotal } : {}),
    existing: display?.existing ?? [], expiresAt: display?.expiresAt ?? null });
  const importRequest = ({ planId, display } = {}) => {
    importSweep();
    try { if (transferMode() === 'off') return { ok: true, approved: true, bypass: true }; } catch { /* fail closed below */ }
    if (typeof planId !== 'string' || !/^[a-f0-9]{64}$/u.test(planId)) return { ok: false, code: 'import_plan_changed', error: 'The file or vault changed since the summary. Nothing was saved.' };
    const old = importApprovals.get(planId);
    if (old?.approved === true) return { ok: true, approved: true, transferId: old.transferId };
    if (old) return { ok: false, code: 'broker_import_approval_required', transferId: old.transferId,
      expiresAt: new Date(old.expiresAt).toISOString(), next: 'Open Relay in Protocolis and approve this import with your PIN.' };
    for (const [oldPlan, oldRow] of importApprovals) if (oldPlan !== planId && oldRow.approved !== true) importApprovals.delete(oldPlan);
    const transferId = randomUUID();
    const expiresAt = clock() + IMPORT_APPROVAL_MS;
    importApprovals.set(planId, { planId, transferId, display: importDestination(display), expiresAt, approved: false, used: false });
    try { notifyRelay({ origin: null, payment: false }); } catch { /* the reply remains authoritative */ }
    return { ok: false, code: 'broker_import_approval_required', transferId,
      expiresAt: new Date(expiresAt).toISOString(), message: 'Waiting for your approval in Protocolis. Open Relay and approve this password import with your PIN.',
      next: 'Open Relay in Protocolis and approve this import, then ask the agent to continue.' };
  };
  const consumeImportApproval = planId => {
    importSweep();
    const row = importApprovals.get(planId);
    if (!row?.approved || row.used) return false;
    row.used = true; importApprovals.delete(planId); return true;
  };
  const cancelImportApproval = planId => { importApprovals.delete(planId); };
  // FRICTION23: the sources of brokerFill's billing rows (billingFillRow): rows that ask what their box says and write the
  // one part. By identity, kept only while the row lives.
  const billingPartSources = new WeakSet();
  // FRICTION23 D9 round 2 (F1): the ONE part a brokerFill row writes of a card's billing address, by its source, for the
  // owner's registration at the write (billingWrittenPart): a name only ('postal code'), never a value.
  const billingWrittenParts = new WeakMap();
  const RECEIPT_MS = 15 * 60_000;
  const DELIVERY_GRACE_MS = 60_000;
  const disposals = new Set();
  const dispose = row => {
    if (row.disposed) return row.disposal;
    row.disposed = true; row.revoked = true; row.finishRelay?.({ allowed: false }); row.approval?.abort(); wipe(row);
    unanswered(row);
    row.redactValues = null;
    row.disposal = Promise.resolve().then(() => row.dispose?.());
    disposals.add(row.disposal);
    row.disposal.then(() => disposals.delete(row.disposal), () => disposals.delete(row.disposal));
    return row.disposal;
  };
  function clear(session) {
    session.revoked = true;
    for (const row of session.preparing) dispose(row);
    for (const row of session.active) dispose(row);
    for (const row of session.slots.values()) dispose(row);
    for (const row of session.pending.values()) dispose(row);
    for (const row of session.sources.values()) dispose(row);
    const disposing = [...session.preparing, ...session.active, ...session.slots.values(), ...session.pending.values(), ...session.sources.values()]
      .map(row => row.disposal);
    session.slots.clear(); session.pending.clear(); session.sources.clear();
    return Promise.allSettled(disposing);
  }
  function sweep() {
    for (const [id, session] of sessions) {
      if (session.expiresAt <= clock()) { clear(session); sessions.delete(id); continue; }
      for (const map of [session.slots, session.pending, session.sources]) for (const [key, row] of map) {
        if (row.expiresAt <= clock()) { map.delete(key); dispose(row); }
      }
      if (session.ephemeral && !session.pending.size && !session.running && !session.active.size && !session.preparing.size) { clear(session); sessions.delete(id); }
    }
  }
  const timer = setInterval(sweep, 1_000); timer.unref?.();
  function sessionFor(token) {
    sweep();
    const session = sessions.get(token);
    if (!session) fail('broker_transfer_session_invalid');
    session.expiresAt = clock() + SESSION_MS;
    return session;
  }
  function slotFor(session, id) {
    const slot = session.slots.get(id);
    if (!slot) fail('broker_private_slot_invalid');
    return slot;
  }
  async function run(row, session) {
    const check = () => {
      const pin = pins();
      if (row.revoked || session.revoked || session.expiresAt <= clock()
        || (row.expiresAt ?? Infinity) <= clock() || typeof pin?.required !== 'boolean'
        || pin.required !== row.pinRequired || (pin.revision ?? null) !== row.pinRevision
        || paymentModeFor(row.destination) !== row.paymentMode || (row.usesPaymentGrant && !paymentRemembered(row) && !purchaseGranted(row))
        || (row.paymentSiteCheck !== undefined && (paymentSiteCheck() === 'off' ? 'off' : 'on') !== row.paymentSiteCheck)
        || (row.usesReceiverGrant && !receiversRemembered(row))
        || transferMode() !== row.mode || siteBinding() !== row.siteBinding || !samePolicy(row)) fail('broker_transfer_revoked');
    };
    // The added late callback intersects only entry-lock policy. Existing
    // unlocked gate timing and revocation behavior stay with beforeWrite.
    check.beforeRelease = () => { if (row.paymentIds) check(); checkSiteLocks(row.destination, row.context?.ruleEvidence); };
    check.beforeWrite = () => { check(); checkSiteLocks(row.destination, row.context?.ruleEvidence); row.writeStarted = true; };
    session.active.add(row);
    try {
      check();
      await refreshSiteLocks(row.destination, row.context?.ruleEvidence);
      check();
      let validateReview = async () => {};
      let rememberApproved = null;
      if (row.paymentIds) {
        if (row.paymentWait && !row.relayApproved) fail('broker_human_approval_private');
        validateReview = async () => { await row.context.validate({reviewText: false}); check(); };
        try { await validateReview(); }
        catch { return { ok: false, code: 'broker_review_context_changed', secretExposed: false }; }
      } else {
        // Every authorization path pins the structural core. Reviewer text
        // is fetched only when a model actually evaluates the transfer.
        // Only the owner can provide evidence and invoke the reviewer. Caller
        // claims, challenge answers, and model-authored text grant no authority.
        let context;
        try { context = row.context ?? await captureRowReview(row); }
        catch (error) { if (error?.code === 'broker_site_locked') throw error; /* Fixed refusal below, never a page exception or private text. */ }
        check();
        if (typeof context?.validate !== 'function') {
          return { ok: false, code: 'broker_review_context_unavailable', secretExposed: false };
        }
        let policy = row.mode === 'approval' ? 'model' : row.mode === 'sobriety' ? row.sobriety.sobrietyPolicy : 'bypass';
        let needsHuman = policy === 'human';
        let needsModel = policy === 'model';
        let escalationReason = null;
        const projected = releaseDestination(row.destination, row.siteBinding);
        const off = row.mode === 'off' && row.siteBinding ? offDestination(projected, context.ruleEvidence) : { destination: projected };
        if (off.denied) return { ok: false, code: off.denied, outcome: 'not_sent', retrySafe: true, secretExposed: false };
        const assessedDestination = off.destination;
        const assessed = assessBrokerTierOne(assessedDestination, context.ruleEvidence);
        const humanReason = brokerHumanOnlyReason(assessedDestination, context.ruleEvidence);
        const personalSources = assessedDestination.sources ?? (assessedDestination.source ? [assessedDestination.source] : []);
        // A mixed bank/card/address fill still needs human review as a whole.
        // Check the card's hard destination rules against its own corresponding
        // targets: an unrelated bank field is not missing card evidence.
        const cardIndexes = personalSources.flatMap((source, index) => source.type === 'card' ? [index] : []);
        const evidenceTargets = context.ruleEvidence?.targets;
        const cardAssessment = cardIndexes.length && Array.isArray(evidenceTargets)
          && evidenceTargets.length === personalSources.length
          && (row.destination.fieldCount === undefined || row.destination.fieldCount === personalSources.length)
          ? assessBrokerTierOne({ ...assessedDestination, source: undefined,
            sources: cardIndexes.map(index => personalSources[index]), fieldCount: cardIndexes.length },
          { targets: cardIndexes.map(index => evidenceTargets[index]) }) : assessed;
        if (cardIndexes.length && cardAssessment.status !== 'pass'
          && !['payment_destination', 'agent_provided_origin'].includes(cardAssessment.reason)) {
          return { ok: false, code: 'broker_payment_destination_refused', reason: cardAssessment.reason, outcome: 'not_sent', retrySafe: true, secretExposed: false,
            ...cardRefusalWords(cardAssessment.reason, cardIndexes.map(index => personalSources[index])) };
        }
        const rules = humanReason ? { status: 'escalate', reason: humanReason } : assessed;
        if (rules.status === 'pass' && (rules.reason === 'personal_address'
          || (rules.reason === 'personal_payment' && row.mode === 'sobriety'))) {
          policy = 'bypass'; needsHuman = false; needsModel = false;
        }
        // Binding ON retains agent provenance/adoption restrictions. A
        // payment page waits too, and so do a card's or an address's other
        // destination risks. A saved credential under off goes where its fill
        // was asked — another site, an unknown saved site, a cross-site form:
        // the owner chose off for no human step there (14 Oct 2026).
        if (policy === 'bypass' && !row.relayApproved && (rules.reason === 'payment_destination'
          || (personalSources.length && rules.reason === 'agent_provided_origin')
          || (personalSources.some(source => source?.type === 'card' || isAddressLikeSource(source)) && ['different_saved_site', 'cross_site_frame',
            'cross_site_form_action', 'internationalized_domain', 'lookalike_domain', 'insecure_form_action', 'saved_site_unknown'].includes(rules.reason)))) needsHuman = true;
        let modelCleared = false;
        const needsAdoption = rules.reason === 'agent_provided_origin';
        if (needsAdoption && row.relayApproved && (!row.relayRemember || row.approvalDestination?.remember?.adoption !== true)) return { ok: false, code: 'broker_adoption_required', outcome: 'not_sent', retrySafe: true, secretExposed: false };
        if (row.relayApproved && row.relayRemember && row.approvalDestination?.remember) rememberApproved = { ...row.approvalDestination.remember, channel: 'relay' };
        if (policy === 'model' && HUMAN_ONLY_ESCALATIONS.has(rules.reason) && row.mode === 'approval') {
          needsModel = false; needsHuman = true; escalationReason = rules.reason;
        } else if (policy === 'model' && HUMAN_ONLY_ESCALATIONS.has(rules.reason)) {
          return { ok: false, code: 'broker_sobriety_unavailable', reason: 'human_required', escalationReason: rules.reason,
            secretExposed: false, message: 'This transfer needs a person. Select human escalation in the Broker app. No secret was released.' };
        }
        if (policy === 'tiered') {
          escalationReason = rules.status === 'pass' ? null : rules.reason;
          if (escalationReason) {
            const route = row.sobriety.sobrietyEscalation;
            if (route === 'none') return { ok: false, code: 'broker_sobriety_unavailable',
              reason: 'no_escalation_configured', escalationReason, secretExposed: false,
              message: `${reasonMessage('no_escalation_configured')} Risk: ${escalationReason}. No secret was released.` };
            if (HUMAN_ONLY_ESCALATIONS.has(escalationReason)) {
              // A model can never clear these; only the terminal relay can.
              if (!['human', 'model-or-human'].includes(route)) return { ok: false, code: 'broker_sobriety_unavailable',
                reason: 'human_required', escalationReason, secretExposed: false,
                message: `${reasonMessage('human_required')} Risk: ${escalationReason}. No secret was released.` };
              needsModel = false;
              needsHuman = true;
            } else {
              needsModel = ['model', 'model-or-human'].includes(route);
              needsHuman = route === 'human';
            }
          }
        }
        let reviewReason = null;
        if (needsModel) {
          let assessment;
          // The reviewer sees owner-derived facts only (no agent selector,
          // field names or identity handle; saved labels as categories).
          try {
            row.validateSource?.();
            const redactValues = [...row.redactValues, ...reviewRedactionsFor(row.destination, context.ruleEvidence)];
            if (row.bytes) redactValues.push(row.bytes.toString('utf8'));
            const pageText = context.getPageText ? await context.getPageText() : context.pageText;
            if (typeof pageText !== 'string' || !pageText.trim()) throw new Error();
            // Initial capture cannot release locked sanitizer inputs before it
            // establishes destinations. Fetch them now with positive evidence,
            // and scrub before any page text reaches an external reviewer.
            checkSiteLocks(row.destination, context.ruleEvidence);
            redactValues.push(...reviewRedactionsFor(row.destination, context.ruleEvidence, true));
            assessment = await review(brokerReviewerInput(row.destination, pageText, redactValues, escalationReason, row.siteBinding));
            modelCleared = assessment?.status === 'clear';
          }
          catch (error) {
            if (error?.code === 'broker_site_locked') throw error;
            /* A missing/failed reviewer never becomes an automatic pass. */
          }
          check();
          if (assessment?.status !== 'clear') {
            reviewReason = safeReviewReason(assessment?.reason);
            if (policy === 'tiered' && row.sobriety.sobrietyEscalation === 'model-or-human'
              && assessment?.status !== 'flagged' && assessment?.reason !== 'model_uncertain') needsHuman = true;
            else return { ok: false, code: assessment?.status === 'flagged' ? 'broker_sobriety_failed' : 'broker_sobriety_unavailable',
              reason: reviewReason, ...(escalationReason ? { escalationReason } : {}), secretExposed: false,
              message: `${reasonMessage(reviewReason)} No secret was released.` };
          }
        }
        validateReview = async () => { await context.validate({ reviewText: modelCleared && !row.writeStarted }); check(); };
        try { await validateReview(); }
        catch { return { ok: false, code: 'broker_review_context_changed', secretExposed: false }; }
        if ((row.mode === 'approval' && rules.reason !== 'personal_address') || needsHuman) {
          let decision;
          // Relay evidence comes from this pinned capture, never tool arguments.
          const observedFormOrigins = [...new Set((context.ruleEvidence?.targets ?? [])
            .flatMap(target => target?.forms ?? []).map(form => {
              try { return new URL(form.origin).origin; } catch { return null; }
            }).filter(origin => origin && origin !== 'null'))].slice(0, 33);
          const remember = brokerRememberCandidate(assessedDestination, context.ruleEvidence);
          const observedFrameOrigins = [...new Set((context.ruleEvidence?.targets ?? []).map(target => target?.origin).filter(origin => origin && origin !== row.destination.origin))];
          const approvalDestination = { ...brokerApprovalDestination(row.destination, getVault?.()?.list?.().entries ?? [], row.siteBinding),
            ...templateFieldsOf(row.destination),
            ...(observedFrameOrigins.length ? {frameOrigins: observedFrameOrigins} : {}),
            ...(remember ? { remember } : {}),
            ...(observedFormOrigins.length ? { observedFormOrigins } : {}),
            ...(escalationReason ? { escalationReason } : {}), ...(reviewReason ? { reviewReason } : {}) };
          // Approval ends with its request and cannot outlive revocation.
          row.approval = new AbortController();
          try {
            const requested = Promise.resolve(approve(approvalDestination, { signal: row.approval.signal,
              timeoutMs: Math.max(1_000, (row.expiresAt ?? clock() + 90_000) - clock()) }));
            const waiting = Symbol('waiting');
            decision = await Promise.race([requested, new Promise(resolve => setImmediate(() => resolve(waiting)))]);
            if (decision === waiting) { row.park?.(); decision = await requested; }
          } catch { /* Refuse below. */ }
          finally { row.approval = null; }
          if (decision?.code === 'broker_relay_required') {
            if (decision.noninteractive === true) answered(row, 'nobody');
            if (decision.noninteractive === true) return { ok: false, code: 'broker_relay_required', secretExposed: false,
              message: 'Ask your user to start apc relay in their own terminal and approve this transfer. Never approve it yourself.' };
            if (row.mode !== 'off' && pins().configured === false) return { ok: false, code: 'broker_pin_setup_required', outcome: 'not_sent', retrySafe: true,
              secretExposed: false, message: 'Set a Relay PIN in Engine settings using the bound vault master password, then open the Relay tab (apc relay).' };
            row.park?.('broker_relay_required');
            decision = await waitForRelay(row, session, approvalDestination);
          }
          if (decision?.allowed !== true) return { ok: false, code: decision?.code === 'broker_relay_required' ? 'broker_relay_required' : 'broker_approval_denied', secretExposed: false, ...(decision?.code === 'broker_relay_required' ? { message: 'Ask your user to start apc relay in their own terminal and approve this transfer. Never approve it yourself.' } : {}) };
          check();
          row.expiresAt = Math.max(row.expiresAt, clock() + DELIVERY_GRACE_MS);
          check();
          row.resumeRequired = row.parked === true;
          row.humanReviewed = true;
          if (needsAdoption && (!remember?.adoption || decision.rememberOrigin !== true)) return { ok: false, code: 'broker_adoption_required', outcome: 'not_sent', retrySafe: true, secretExposed: false };
          if (decision.rememberOrigin === true && remember) rememberApproved = { ...remember, channel: 'relay' };
        }
      }
      const deliver = async () => {
      check();
      await refreshSiteLocks(row.destination, row.context?.ruleEvidence);
      check();
      if (row.humanReviewed) { try { await validateReview(); } catch { return { ok: false, code: 'broker_review_context_changed', secretExposed: false }; } }
      // A passkey sign-in a person said to remember: the broker records the origin in
      // its own protected record once the ceremony answers (never from a model's clearance).
      const result = await row.perform(check, validateReview,
        { rememberOrigin: rememberApproved?.passkey === true && rememberApproved.channel === 'relay' });
      // URLSEARCH1112 (Advisor rulings 139-141 and 143): a delivered fill is TOLD to the owner's use recorder, here, once
      // the delivery's outcome is fixed. Told, not asked: it is not awaited, nothing it returns or throws is read, and the
      // result below is the one already made. Every fill passes here (a private fill, a batch, the headless lane, a
      // sign-in's boxes). Where it went: the origin that received the value, a frame's own when the box is in a frame
      // (the fill's receivedBy, or what the caller said of its own pinned boxes), else the pinned page's. A refused, lost
      // or partial write is not ok and tells nothing.
      if (result?.ok === true && row.destination?.action === 'fill') {
        try {
          const said = typeof row.deliveredTo === 'function' ? row.deliveredTo() : null;
          const origin = typeof result.receivedBy === 'string' ? result.receivedBy : row.destination.origin;
          noteDelivered(Array.isArray(said) ? said
            : (row.destination.sources ?? (row.destination.source ? [row.destination.source] : [])).map(source => ({ entryId: source?.entryId, origin })));
          // A single approval covers the one transfer, even when its payload has several fields.
          // History is told once per approved delivery, not once per source field.
          if (row.approvalWasAsked === true && row.historyDelivered !== true) {
            row.historyDelivered = true;
            noteHistoryDelivered({ origin, transferId: row.relayTransferId ?? row.parkId ?? null });
          }
        } catch { /* the delivery is over; its outcome does not move */ }
      }
      if (result?.ok === true && row.paymentMode === 'ask' && row.relayApproved) grantPurchase(row);
      // One wait per item and site exists by construction; once its approved fill is delivered, the wait is over.
      if (row.paymentMode === 'ask' && row.relayApproved) for (const id of row.paymentIds ?? []) purchaseWaits.delete(purchaseKey(id, row.destination.origin));
      if (result?.ok === true && (row.rememberPayment || row.rememberReceivers) && row.relayApproved) {
        try {
          check();
          if (row.rememberReceivers) rememberReceivers(row.destination.origin, row.receiverOrigins);
          else rememberPayment(row.destination.origin, row.paymentIds, row.paymentReceivers);
          return { ...result, originRemembered: true };
        } catch (error) { return { ...result, originRemembered: false,
          ...(error?.code === 'vault_fenced' ? { rememberError: 'vault_fenced' } : {}),
          message: 'The payment details were filled, but the permission could not be saved.' }; }
      }
      if (result?.ok === true && rememberApproved && rememberApproved.passkey !== true) {
        // Persist after delivery: changing metadata earlier invalidates the
        // original entry revision pinned by single and batch fill paths.
        try {
          check();
          const vault = getVault?.();
          const entry = vault?.isOpen && vault.list().entries.find(item => item.id === rememberApproved.entryId);
          if (!entry) throw new Error();
          if (rememberApproved.adoption === true) vault.adoptAgentOrigin(entry.id, rememberApproved.origin, {who: 'local-owner', channel: rememberApproved.channel});
          else if (entry.agentOrigin && row.siteBinding) throw new Error();
          vault.approveAllowedRelationships(entry.id, rememberApproved.relationships, {who: 'local-owner', channel: rememberApproved.channel});
          await vault.save();
          return { ...result, originRemembered: true };
        } catch (error) { return { ...result, originRemembered: false,
          ...(error?.code === 'vault_fenced' ? { rememberError: 'vault_fenced' } : {}),
          message: 'The transfer completed, but the allowed origin could not be saved.' }; }
      }
      return result;
      };
      // STRIPECARD01431 (the routing seat's ruling, 6 Dec 2026 01:34Z: "the approval-path further pass: YES ... hosted relay
      // and payment-mode ask need the late ZIP too"). A caller of prepare() may give ONE step (afterDelivery) to run once
      // this row's own delivery is over. The personal fill's further pass (a box a processor's element adds once the
      // number is in) starts from it, as a transfer of its own: its own plan, its own review, this gate from the top.
      // Nothing of this row's approval is handed to it; what it may reuse is only what this gate grants any later
      // transfer (one approval per purchase in 'ask'). Before this, a fill that waited for a person never got that pass:
      // the gate ran it after the personal fill's own code had returned.
      //   - When: after deliver() has returned, so the row's approvals are recorded (grantPurchase, the remembered
      //     permission); and after the row's pinned target is disposed (awaited here), its released values gone.
      //   - Where: in the SAME piece of work as the delivery. A parked row's delivery is handed to `resume`, which puts
      //     it in line with the owner's own work on the page; the step is inside that same turn, so no other op runs
      //     between the two and the owner closes the fill once, with the step's answer.
      //   - For a row that was cancelled or whose session was closed while it was delivered, the step is only TOLD
      //     (skipped: true), so that it starts nothing; its answer is not used.
      //   - The row's receipt slot is kept for the step's duration (a waiting row otherwise expires a minute after its
      //     approval, and the receipt of a card already typed would be lost).
      //   - The step is given the row's receipt and whether a person approved this row; its answer is the receipt as it
      //     stands. No answer, or a step that throws, and the receipt is the row's own. Once per row.
      const delivered = async () => {
        const result = await deliver();
        const step = row.afterDelivery;
        row.afterDelivery = null;
        if (typeof step !== 'function') return result;
        row.delivered = true;
        row.expiresAt = Math.max(row.expiresAt ?? 0, clock() + RECEIPT_MS);
        const approvedByPerson = row.relayApproved === true || row.humanReviewed === true;
        try { await dispose(row); } catch { /* the target's own disposal reports nothing */ }
        // (Told so, so the caller starts nothing of its own for this row either; what it answers is not used.)
        if (row.cancelled === true || session.revoked) { try { await step(receiptOf(row, result), { approvedByPerson, skipped: true }); } catch { /* nothing is started */ } return result; }
        let answer;
        try { answer = await step(receiptOf(row, result), { approvedByPerson }); } catch { return result; }
        if (!answer || typeof answer !== 'object') return result;
        row.stepAnswered = true;
        return answer;
      };
      return await (row.resumeRequired ? resume(delivered, row.destination) : delivered());
    }
    catch (error) { if (error?.code === 'broker_site_locked') return withBrokerDenial({ ok: false, code: error.code,
      ...brokerDenialDetails(error.code),
      outcome: row.writeStarted ? 'unknown' : 'not_sent', retrySafe: !row.writeStarted, secretExposed: false });
      if (!row.writeStarted && error?.code === 'broker_personal_field_invalid' && row.paymentIds) {
        return { ok: false, code: 'broker_payment_destination_refused', reason: 'saved_field_unconfirmed',
          message: 'A saved card field conflicts with the selected card part. Nothing was written.',
          next: 'Report the conflict. Do not guess a different label or retry the payment.',
          outcome: 'not_sent', retrySafe: false, secretExposed: false };
      }
      // LINKTRAPS R1: the receiving document's own origin was checked inside the write's own evaluate: nothing was written.
      // ATTACK-EDGE-FRAMES-BUILD ruling 7 (R21): a box its focus handler replaced or moved got nothing, and is said so: the setter
      // never ran, so asking again (a new pin, a new review) repeats nothing that was sent.
      if (error?.code === 'apc_broker_browser_port_target_moved_on_focus') return withBrokerDenial({ ok: false,
        code: error.code, ...brokerDenialDetails(error.code), outcome: 'not_sent', retrySafe: true, secretExposed: false });
      if (['apc_broker_browser_port_origin_changed', 'apc_broker_browser_port_origin_opaque'].includes(error?.code)) return withBrokerDenial({ ok: false,
        code: error.code, ...brokerDenialDetails(error.code), outcome: 'not_sent', retrySafe: false, secretExposed: false });
      // SELECTFILL01431: a dropdown the value chooses no single option of (or a secret refused a page's own list) is said
      // as that, with the list's words, on every route through this gate; every such refusal is made before the first write.
      { const choice = row.writeStarted ? null : brokerChoiceRefusal(error, { field: typeof error?.field === 'string' ? error.field : null }); if (choice) return choice; }
      return { ok: false, code: 'broker_private_delivery_failed',
      error: row.writeStarted ? 'Delivery could not be confirmed. Inspect the destination before repeating the transfer.' : 'Nothing was sent. Refresh the destination and retry.',
      outcome: row.writeStarted ? 'unknown' : 'not_sent', retrySafe: !row.writeStarted }; }
    finally { session.active.delete(row); dispose(row); }
  }
  async function waitForRelay(row, session, destination) {
    const transferId = row.parkId ?? randomUUID();
    row.personAsked = true;
    row.humanRelay = true; row.relayTransferId = transferId; row.approvalDestination = destination;
    session.pending.set(transferId, row);
    tellPerson(transferId, row);
    let timeout;
    try {
      return await new Promise(resolve => {
        row.finishRelay = resolve;
        timeout = setTimeout(() => resolve({ allowed: false, code: 'broker_relay_required' }), Math.max(1, Math.min(relayWaitMs, row.expiresAt - clock())));
      });
    } finally {
      clearTimeout(timeout); row.finishRelay = null;
      if (transferId !== row.parkId) session.pending.delete(transferId); row.humanRelay = false; row.relayTransferId = null;
    }
  }
  // What a row's result reads as for its caller: a refusal before any write is "not sent, safe to retry"; the boxes the
  // earlier passes of the same fill wrote are named beside it.
  const receiptOf = (row, result) => {
    const receipt = result?.ok === false && !row.writeStarted && !result.outcome ? { ...result, outcome: 'not_sent', retrySafe: true } : result;
    if (!row.priorWrittenFields?.length) return receipt;
    const writtenFields = [...new Set([...row.priorWrittenFields, ...(receipt.writtenFields ?? [])])];
    return { ...receipt, writtenFields, writtenFieldCount: writtenFields.length,
      ...(receipt.ok === false ? { partial: true, retrySafe: false } : {}) };
  };
  async function start(row, session) {
    // (A row whose step answered: the answer is the receipt as it stands, see run().)
    const receiptFor = result => (row.stepAnswered === true ? result : receiptOf(row, result));
    if (!parkApprovals) return run(row, session).then(receiptFor);
    let parked;
    const waiting = new Promise(resolve => { parked = resolve; });
    row.park = (code = 'broker_approval_pending') => {
      if (row.parked) return;
      row.parked = true;
      row.parkId = randomUUID();
      session.pending.set(row.parkId, row);
      parked({ ok: false, code, transferId: row.parkId,
        expiresAt: new Date(row.expiresAt).toISOString(), secretExposed: false,
        next: 'brokerTransferComplete' });
    };
    const running = run(row, session).then(result => {
      const receipt = receiptFor(result);
      row.completed = receipt; row.expiresAt = clock() + RECEIPT_MS; return receipt;
    });
    return Promise.race([running, waiting]);
  }
  async function preflight(session, row, destination) {
    // Browser capture yields before run() owns the row. Relay polling and the
    // expiry sweep must see this work, including ephemeral personal transfers.
    session.preparing.add(row);
    try { return await capturePreflight(session, row, destination); }
    finally { session.preparing.delete(row); }
  }
  async function capturePreflight(session, row, destination) {
    if (session.revoked || session.expiresAt <= clock()) { dispose(row); fail('broker_transfer_session_invalid'); }
    // Capture before any asynchronous page capture or approval wait. Later
    // vault edits must not expose old values in the pinned destination copy.
    try { row.redactValues ??= reviewRedactionsFor(destination); }
    catch { dispose(row); fail('broker_review_context_unavailable'); }
    let mode, pin, sobriety;
    try {
      mode = transferMode(); pin = pins(); sobriety = policySnapshot(); row.paymentMode = paymentModeFor(destination);
      if (!['approval', 'sobriety', 'pin', 'off'].includes(mode)
        || typeof pin?.required !== 'boolean' || pin.required !== (mode === 'pin')) throw new Error();
    } catch { dispose(row); fail('broker_settings_unavailable'); }
    row.siteBinding = siteBinding();
    row.sobriety = sobriety; row.mode = mode; row.destination = destination; row.pinRevision = pin.revision ?? null; row.pinRequired = pin.required;
    if (session.slots.size + session.pending.size + session.active.size >= 64) { dispose(row); fail('broker_transfer_capacity'); }
    // Addresses bypass every gate only after owner-derived structural proof.
    try { row.context = await captureRowReview(row); }
    catch (error) {
      dispose(row);
      if (error?.code === 'broker_site_locked') return withBrokerDenial({ ok: false, code: error.code,
        ...brokerDenialDetails(error.code), outcome: 'not_sent', retrySafe: true, secretExposed: false });
      return { ok: false, code: 'broker_review_context_unavailable', outcome: 'not_sent', retrySafe: true, secretExposed: false };
    }
    row.pendingKey = JSON.stringify({ destination, fingerprint: row.context?.documentFingerprint, evidence: row.context?.ruleEvidence });
    for (const [token, other] of sessions) for (const [id, pending] of other.pending) {
      if (typeof row.context?.documentFingerprint === 'string' && !pending.disposed && !pending.completed && pending.pendingKey === row.pendingKey && policyMatches(pending)) {
        await dispose(row);
        return { ok: false, code: waitingForPrivateDecision(pending) || pending.humanRelay ? 'broker_relay_required' : 'broker_approval_pending',
          transferId: pending.parkId ?? id, transferSession: token, expiresAt: new Date(pending.expiresAt).toISOString(), secretExposed: false, next: 'brokerTransferComplete' };
      }
    }
    const projected = releaseDestination(destination, row.siteBinding);
    if (row.totpTarget === true && row.context?.ruleEvidence?.targets?.[0]?.code !== true
      // (a separate entry's code goes, as in 1.0.27, into any box that is no password's, user name's or key's)
      && !(destination.source?.type === 'totp-seed' && ['one-time-code', 'unknown'].includes(row.context?.ruleEvidence?.targets?.[0]?.kind))) {
      await dispose(row);
      return withBrokerDenial({ ok: false, code: 'broker_totp_target_invalid', outcome: 'not_sent', retrySafe: true, secretExposed: false });
    }
    // FRICTION23 (the non-author review's F1 and F8, 5 Dec 2026): a card's billing address pointed at a password, a
    // username, a card-number, a search, a comment or a promo box is refused here, before any gate or approval, as the
    // payment gate refused it (assessPersonalTierOne: the box's own evidence decides).
    {
      const all = projected.sources ?? (projected.source ? [projected.source] : []);
      const billing = all.flatMap((source, index) => (isCardBillingSource(source) ? [index] : []));
      const seen = row.context?.ruleEvidence?.targets;
      // (The second review's finding 1: only a caller that asks what the box says and writes the ONE part carries a card's
      // billing address: the private fill, the personal fill's planned rows, and brokerFill's billing rows. Any other
      // caller of this gate, the headless sign-in lane's step fill or a sign-in's own boxes, writes whatever it resolved
      // and never asked the box: refused here, whole line never typed, unless the box itself says it is a billing
      // address's box, which takes the line as it always did.)
      const given = destination.sources ?? (destination.source ? [destination.source] : []);
      const inParts = row.billingParts === true || (given.length === all.length && billing.every(index => billingPartSources.has(given[index])))
        || (Array.isArray(seen) && seen.length === all.length && billing.every(index => seen[index]?.paymentField === 'billing address'));
      // (The routing seat's ruling 4 on seal request 1, 5 Dec 2026: a card whose billing address the agent may NOT read, a
      // site-locked or hidden card, gives it only to an address's box, a part's or a whole one's, by the box's own
      // evidence: a box that says nothing of what it asks for would show the page a text the agent may not see. A card
      // the agent may read is as on the base.)
      const unread = billing.some(index => {
        let entry = null;
        try { entry = getVault?.()?.list?.().entries.find(row => row.id === all[index].entryId) ?? null; } catch { entry = null; }
        const readable = entry !== null && [all[index].fields ?? all[index].field].flat().every(field => agentPageReading(entry, field) === 'plain');
        return !readable && !(typeof seen?.[index]?.addressPart === 'string' || seen?.[index]?.paymentField === 'billing address');
      });
      if (billing.length && (!inParts || unread || (Array.isArray(seen) && seen.length === all.length
        && assessPersonalTierOne({ action: 'fill', origin: projected.origin, sources: billing.map(index => all[index]), fieldCount: billing.length },
          { targets: billing.map(index => seen[index]) })?.reason === 'non_credential_field'))) {
        dispose(row);
        return { ok: false, code: 'broker_payment_destination_refused', reason: 'non_credential_field', outcome: 'not_sent', retrySafe: true, secretExposed: false };
      }
    }
    if (row.paymentMode && row.paymentMode !== 'legacy') {
      // Only an owner-pinned wallet fill can use this gate. In particular a
      // mixed login and payment batch cannot borrow the wallet's permission.
      const sources = projected.sources ?? [projected.source];
      // AGENTPAYS01431: the person's site check decides only whether SITE judgements run; every field and form check
      // runs for every field either way (assessPersonalTierOne, siteRisks).
      row.paymentSiteCheck = paymentSiteCheck() === 'off' ? 'off' : 'on';
      const siteRisks = !(row.paymentSiteCheck === 'off' && ['off', 'ask'].includes(row.paymentMode));
      let assessed = assessPersonalTierOne(projected, row.context?.ruleEvidence, true, { siteRisks });
      if (typeof row.context?.validate !== 'function') assessed = { reason: 'target_evidence_unavailable' };
      if (row.siteBinding && sources.some(source => isWalletSource(source) && !sameBrokerSite(source.origin, destination.origin)))
        assessed = { reason: 'different_saved_site' };
      // The person's older PIN modes (remember, pin) keep every site refusal: they were chosen for safety.
      if (!['personal_payment', 'payment_destination'].includes(assessed?.reason)) {
        dispose(row);
        return { ok: false, code: 'broker_payment_destination_refused', reason: assessed?.reason ?? 'target_evidence_unavailable',
          outcome: 'not_sent', retrySafe: true, secretExposed: false, ...cardRefusalWords(assessed?.reason, sources) };
      }
      try {
        row.paymentIds = [...new Set(sources.filter(isWalletSource).map(source => bounded(source.entryId)))];
        // A site/item grant cannot silently hand the item to a different
        // embedded origin. A previously approved KDBX relationship is also
        // valid evidence for that particular field's recipient.
        row.paymentReceivers = sources.flatMap((source, index) => {
          const target = row.context.ruleEvidence.targets[index];
          if (!isWalletSource(source) || target.origin === destination.origin) return [];
          const fieldPolicy = assessPersonalTierOne({action: 'fill', origin: destination.origin, source}, {targets: [target]}, true);
          return fieldPolicy.reason === 'personal_payment' ? [] : [{entryId: source.entryId, origin: target.origin}];
        });
        row.ambiguousPayment = sources.some((source, index) => isWalletSource(source) && !row.context.ruleEvidence.targets[index].paymentField);
        row.rememberPayment = row.paymentMode === 'remember' && !row.ambiguousPayment;
        row.usesPaymentGrant = (row.rememberPayment && paymentRemembered(row)) || (row.paymentMode === 'ask' && purchaseGranted(row));
      } catch { dispose(row); fail('broker_settings_unavailable'); }
      // AGENTPAYS01431: 'off' (the agent pays) never waits for a person: not for an unlabelled field, not for the
      // payment processor's own frame. What still stops it is the refusal above (a lookalike or international domain,
      // a form or frame that sends elsewhere, an insecure form): a refusal, never a Relay request.
      row.paymentWait = row.paymentMode === 'off' ? false : !row.usesPaymentGrant;
      if (!row.paymentWait) return start(row, session);
      if (row.paymentMode === 'ask') {
        const waiting = waitingPurchase(row);
        const pending = waiting ? session.pending.get(waiting) : null;
        if (pending && !pending.revoked && (pending.expiresAt ?? Infinity) > clock()) {
          dispose(row);
          // No transfer id of its own: completing the OTHER field's transfer would answer that field's receipt, never
          // this one's. The one route is to repeat this fill once the person has approved.
          return { ok: false, code: 'broker_payment_approval_pending', waitsOn: waiting, samePurchase: true, secretExposed: false,
            outcome: 'not_sent', retrySafe: true, expiresAt: new Date(pending.expiresAt).toISOString(),
            message: hostHolds
              ? 'Nothing was filled. This field waits on the one yes already asked for this card on this site. Complete that transfer first (brokerTransferComplete with its transferSession and the transferId in waitsOn): your user is asked in the chat. Then repeat this same fill; it goes through without asking again.'
              : 'Nothing was filled. This field waits on the one approval already asked for this payment item on this site. Once your user approves it in Relay, repeat this same fill; it then goes through without asking again.',
            next: 'repeat this fill after the approval' };
        }
      }
    }
    const earlyRules = assessBrokerTierOne(projected, row.context?.ruleEvidence);
    if (earlyRules.status === 'pass' && earlyRules.reason === 'personal_address') return start(row, session);
    if (mode === 'off' && !row.paymentWait) {
      // User-entry exceptions can still wait for a person in off mode. Keep
      // their pinned request bounded, just like protected human approvals.
      row.expiresAt = Math.min(row.expiresAt ?? Infinity, clock() + 180_000);
      return start(row, session);
    }
    if (session.pending.size >= 16) { dispose(row); fail('broker_transfer_capacity'); }
    const transferId = randomUUID();
    row.expiresAt = Math.min(row.expiresAt ?? Infinity, clock() + (hostAsks(row) ? HOST_CARD_HOLD_MS : row.paymentWait || ['approval', 'pin'].includes(mode) || sobriety.sobrietyPolicy === 'human'
      || (sobriety.sobrietyPolicy === 'tiered' && ['human', 'model-or-human'].includes(sobriety.sobrietyEscalation)) ? 180_000 : CHECK_MS));
    if (waitingForPrivateDecision(row)) {
      const confirmationOnly = confirmationOnlyPayment(row);
      if (!confirmationOnly && (row.paymentWait ? pin.configured !== true : pin.configured === false)) { dispose(row); return { ok: false, code: 'broker_pin_setup_required', outcome: 'not_sent', retrySafe: true,
        secretExposed: false, message: 'Set a Relay PIN in Engine settings using the bound vault master password, then open the Relay tab (apc relay).' }; }
      // The relay authorizes the already-pinned projection. Completing an
      // approved PIN transfer must never capture a new destination baseline.
      session.active.add(row);
      try { row.context ??= await captureRowReview(row); }
      catch { /* fixed refusal below */ }
      finally { session.active.delete(row); }
      if (session.revoked || row.revoked || !policyMatches(row)) { dispose(row); fail('broker_transfer_revoked'); }
      if (typeof row.context?.validate !== 'function') {
        dispose(row); return { ok: false, code: 'broker_review_context_unavailable', secretExposed: false };
      }
      const assessed = assessBrokerTierOne(projected, row.context.ruleEvidence);
      const reason = row.paymentWait ? 'payment_destination' : brokerHumanOnlyReason(projected, row.context.ruleEvidence) ?? (assessed.status === 'pass' ? null : assessed.reason);
      const observedFormOrigins = [...new Set((row.context.ruleEvidence?.targets ?? [])
        .flatMap(target => target?.forms ?? []).map(form => { try { return new URL(form.origin).origin; } catch { return null; } })
        .filter(origin => origin && origin !== 'null'))].slice(0, 33);
      const observedFrameOrigins = [...new Set((row.context.ruleEvidence?.targets ?? []).map(target => target?.origin).filter(origin => origin && origin !== destination.origin))];
      const remember = !row.paymentWait && brokerRememberCandidate(projected, row.context.ruleEvidence);
      row.approvalDestination = { ...(confirmationOnly ? {paymentApproval: 'confirm'} : {}),
        ...(row.rememberPayment ? {paymentRemember: true} : {}),
        ...(row.rememberReceivers ? {paymentRememberReceivers: row.receiverOrigins} : {}), ...(remember ? { remember } : {}), ...brokerApprovalDestination(destination, getVault?.()?.list?.().entries ?? [], row.siteBinding),
        ...templateFieldsOf(destination),
        ...(observedFrameOrigins.length ? {frameOrigins: observedFrameOrigins} : {}),
        ...(reason ? { escalationReason: reason } : {}), ...(observedFormOrigins.length ? { observedFormOrigins } : {}) };
      session.pending.set(transferId, row);
      if (row.paymentMode === 'ask') for (const id of row.paymentIds ?? []) purchaseWaits.set(purchaseKey(id, destination.origin), transferId);
      return relayRequired(transferId, row);
    }
    // Default mode needs one caller request, with one independent review
    // inside it. There is no agent self-certification or reusable sober token.
    if (mode === 'sobriety') return start(row, session);
    session.pending.set(transferId, row);
    return { ok: false, code: 'broker_approval_required', transferId,
      expiresAt: new Date(row.expiresAt).toISOString(), destination,
      approvalRequired: true,
      message: 'Complete this transfer to run the independent review, then ask your user to approve through apc relay in their own terminal. Never approve it yourself.',
      next: 'brokerTransferComplete', secretExposed: false };
  }
  function relayRequired(transferId, row) {
    // Keep the pending transfer identity on the row so the History delivery and
    // the agent's completion answer can coalesce to one fill row.
    row.parkId ??= transferId;
    // CARDPOPUP1017: the host puts the question to its person itself. No Relay notice is raised, and the words name the
    // one step that brings the question up (hostCardWords, for a reply marked approvalBy).
    if (hostAsks(row)) return { ok: false, code: 'broker_relay_required', transferId, destination: row.destination,
      expiresAt: new Date(row.expiresAt).toISOString(), secretExposed: false, next: 'brokerTransferComplete',
      approvalBy: 'host', message: HOST_CARD_MESSAGE };
    row.personAsked = true;
    tellPerson(transferId, row);
    return { ok: false, code: 'broker_relay_required', transferId, destination: row.destination,
      expiresAt: new Date(row.expiresAt).toISOString(), secretExposed: false,
      next: 'brokerTransferComplete',
      message: confirmationOnlyPayment(row)
        ? 'Ask your user to approve this payment in Relay (the app, or apc relay in their own terminal). Never approve it yourself.'
        : 'Ask your user to run apc relay in their own terminal and approve this transfer. Never ask for the PIN in chat or tool arguments. After approval, call brokerTransferComplete with the same session and transfer ID.' };
  }
  function policyMatches(row) {
    const pin = pins(), mode = transferMode();
    return typeof pin?.required === 'boolean' && pin.required === (mode === 'pin')
      && paymentModeFor(row.destination) === row.paymentMode && mode === row.mode && siteBinding() === row.siteBinding && samePolicy(row) && pin.required === row.pinRequired && (pin.revision ?? null) === row.pinRevision;
  }
  function totpEntry(vault, entryId) {
    const entry = vault?.list?.().entries?.find(item => item.id === entryId);
    if (!entry || !['totp-seed', 'login'].includes(entry.type)) fail('broker_entry_absent');
    const seedField = totpSeedFieldOf(entry);
    if (!seedField) fail('broker_totp_unconfigured');
    // Metadata is safe to inspect before the transfer gate. The protected seed
    // itself is deliberately not read here; only the post-gate write path may
    // call revealValue with TOTP_SEED_DERIVE.
    const parsed = { digits: null, period: null, algorithm: null };
    const readMeta = (name, fallback) => {
      try {
        const value = Number(vault.revealValue(entryId, name));
        return Number.isSafeInteger(value) ? value : fallback;
      } catch { return fallback; }
    };
    let algorithm = parsed.algorithm;
    try { const value = vault.revealValue(entryId, 'TOTP Algorithm'); if (typeof value === 'string') algorithm = value; } catch { /* defaults from seed */ }
    return { entry, seedField, digits: readMeta('TOTP Digits', parsed.digits), period: readMeta('TOTP Period', parsed.period), algorithm };
  }
  function vaultEntry(entryId, field, { storing = false } = {}) {
    bounded(entryId); bounded(field, 64);
    if ((storing ? ['Title', 'URL', 'Notes', 'UserName'] : ['Title', 'URL', 'Notes']).includes(field) || brokerReservedField(field)) fail('broker_private_field_invalid');
    const vault = getVault();
    if (!vault?.isOpen) fail('broker_locked');
    const entry = vault.list().entries.find(item => item.id === entryId);
    if (!entry) fail('broker_entry_absent');
    // A login's own setup key is used only to make a code (totpFill), never typed as it is.
    if (!storing && entry.type === 'login' && totpSeedFieldOf({ ...entry, fields: entry.fields.filter(row => row.label === field) }) !== null) fail('broker_private_field_invalid');
    return { vault, entry };
  }
  const api = {
    open() {
      sweep();
      if (sessions.size >= 32) fail('broker_transfer_capacity');
      const transferSession = randomUUID();
      const expiresAt = clock() + SESSION_MS;
      sessions.set(transferSession, { expiresAt, slots: new Map(), pending: new Map(), sources: new Map(), active: new Set(), preparing: new Set(), revoked: false });
      return { ok: true, transferSession, expiresAt: new Date(expiresAt).toISOString() };
    },
    async close(token) {
      const session = sessionFor(token), disposed = clear(session);
      sessions.delete(token);
      const results = await disposed;
      return results.some(result => result.status === 'rejected')
        ? { ok: false, code: 'broker_close_unconfirmed', outcome: 'unknown', retrySafe: false }
        : { ok: true };
    },
    async reset() {
      for (const session of sessions.values()) clear(session);
      sessions.clear();
      importApprovals.clear();
      const results = await Promise.allSettled([...disposals]);
      return results.some(result => result.status === 'rejected')
        ? { ok: false, code: 'broker_close_unconfirmed', outcome: 'unknown', retrySafe: false }
        : { ok: true };
    },
    dispose() { clearInterval(timer); return api.reset(); },
    // These two methods are wired exclusively to the relay listener, never
    // the agent command handler. A PIN grants one pinned transaction; it is
    // neither a session unlock nor a bearer token returned to the agent.
    relayListen() { return api.relayList(); },
    importApproval: importRequest,
    consumeImportApproval,
    cancelImportApproval,
    relayList() {
      sweep();
      const transfers = [];
      for (const session of sessions.values()) for (const [transferId, row] of session.pending) {
        if ((row.paymentIds && (row.completed || row.delivered === true)) || (!waitingForPrivateDecision(row) && (!row.humanRelay || row.relayTransferId !== transferId))) continue;
        let valid = false;
        try { valid = policyMatches(row); } catch { /* fail closed */ }
        if (!valid) { session.pending.delete(transferId); dispose(row); continue; }
        transfers.push({ transferId, destination: row.approvalDestination ?? brokerApprovalDestination(row.destination, getVault?.()?.list?.().entries ?? [], row.siteBinding),
          expiresAt: new Date(row.expiresAt).toISOString(), approved: row.relayApproved === true });
      }
      importSweep();
      for (const row of importApprovals.values()) transfers.push({ transferId: row.transferId, destination: row.display,
        expiresAt: new Date(row.expiresAt).toISOString(), approved: row.approved === true });
      return { ok: true, transfers };
    },
    async relayDecline(command) {
      importSweep();
      for (const row of importApprovals.values()) if (row.transferId === command?.transferId) {
        importApprovals.delete(row.planId);
        return { ok: true, declined: true, transferId: command.transferId };
      }
      return { ok: false, code: 'broker_transfer_invalid' };
    },
    async relayApprove(command) {
      sweep();
      importSweep();
      for (const importRow of importApprovals.values()) if (importRow.transferId === command.transferId) {
        if (importRow.approved || importRow.used || importRow.expiresAt <= clock()) { importApprovals.delete(importRow.planId); return { ok: false, code: 'broker_transfer_invalid' }; }
        try {
          const result = await verifyRelayPin(command.pin, 'login');
          if (!result?.allowed) return { ok: false, code: ['broker_pin_incorrect', 'broker_pin_locked'].includes(result?.code) ? result.code : 'broker_pin_unavailable' };
          importRow.approved = true;
          return { ok: true, approved: true, transferId: command.transferId };
        } catch { return { ok: false, code: 'broker_pin_unavailable' }; }
      }
      let session, row;
      for (const candidate of sessions.values()) {
        const pending = candidate.pending.get(command.transferId);
        if ((pending && waitingForPrivateDecision(pending)) || (pending?.humanRelay && pending.relayTransferId === command.transferId)) { session = candidate; row = pending; break; }
      }
      if (!row) return { ok: false, code: 'broker_transfer_invalid' };
      if (row.verifying) return { ok: false, code: 'broker_relay_busy' };
      const valid = () => !command.signal?.aborted && !session.revoked && !row.revoked && row.expiresAt > clock()
        && session.pending.get(command.transferId) === row && policyMatches(row);
      row.verifying = true;
      try {
        if (!valid()) { dispose(row); return { ok: false, code: 'broker_transfer_policy_changed' }; }
        const confirmationOnly = confirmationOnlyPayment(row);
        if (!confirmationOnly && command.confirmationVerified === true)
          return { ok: false, code: 'broker_pin_unavailable' };
        const result = confirmationOnly
          ? { allowed: command.confirmationVerified === true }
          : await verifyRelayPin(command.pin, row.paymentWait ? 'payment' : 'login');
        if (!result?.allowed) return { ok: false, code: ['broker_pin_incorrect', 'broker_pin_locked'].includes(result?.code)
          ? result.code : 'broker_pin_unavailable' };
        if (!valid()) { dispose(row); return { ok: false, code: 'broker_transfer_policy_changed' }; }
        if (row.relayApproved) return { ok: false, code: 'broker_transfer_invalid' };
        row.relayApproved = true;
        row.relayRemember = command.rememberOrigin === true;
        row.expiresAt = Math.max(row.expiresAt, clock() + DELIVERY_GRACE_MS);
        row.finishRelay?.({ allowed: true, channel: 'relay', ...(row.approvalDestination?.remember && command.rememberOrigin === true ? {rememberOrigin: true} : {}) });
        answered(row, 'yes');
        return { ok: true, approved: true, transferId: command.transferId };
      } catch { return { ok: false, code: 'broker_pin_unavailable' }; }
      finally { row.verifying = false; }
    },
    // CARDPOPUP1017: for the owner's ping. Null in a session no host started. Otherwise: that a host answers for cards
    // here, the name of its secret (so the host can tell its own session from another's; absent when the secret was
    // unusable) and what waits for its person now: the page's site, the frames that would receive card boxes, each
    // card's title without digits. Never a value, a field name or an entry id.
    hostCardApproval() {
      if (!hostHolds) return null;
      sweep();
      const waiting = [];
      for (const session of sessions.values()) for (const [transferId, row] of session.pending) {
        if (!hostAsks(row) || row.relayApproved || row.completed || row.delivered === true || row.revoked || row.disposed) continue;
        waiting.push({ transferId, site: row.destination.origin,
          ...(row.approvalDestination?.frameOrigins?.length ? { frames: row.approvalDestination.frameOrigins.slice(0, 8) } : {}),
          cards: hostCardNames(row), expiresAt: new Date(row.expiresAt).toISOString() });
      }
      return { by: 'host', ...(hostKey === null ? {} : { key: hostCardMac(hostKey, 'session') }), waiting: waiting.slice(0, 16) };
    },
    release(command) {
      const session = sessionFor(command.transferSession);
      const map = command.transferId ? session.pending : session.slots;
      const id = command.transferId ?? command.slot;
      const row = map.get(id);
      if (!row) fail('broker_private_slot_invalid');
      map.delete(id); dispose(row);
      return { ok: true, released: true };
    },
    // FRICTION23 (the non-author review's F1, 5 Dec 2026): brokerFill's row for a card's billing address, null for any other
    // source. Its box says what it asks for at the review (the payment meaning and the address part, as a private fill's
    // box does), so the gate refuses a search, a password or a card-number box before anything is released; and
    // `billingPart(text)` gives what that box takes: the text for a box that asks for no part of an address, the ONE part
    // for a part's box (a state or a country chosen by its meaning), or null where nothing may be written (the text does
    // not split, has no such part, or the box asks for several parts): never the whole line into a part's box.
    // FRICTION23 D9 round 2 (F1): the part a brokerFill billing row wrote, by the source the owner holds; null for any other.
    billingWrittenPart(source) { return (source !== null && typeof source === 'object' ? billingWrittenParts.get(source) : null) ?? null; },
    billingFillRow({ name, target, snapshot, secret = true } = {}) {
      // (D9: every row of brokerFill passes here. The box of a value the agent may not read is masked in page reads, whatever
      // its name: an address-like entry's or a card's, the only types fillMasksBox speaks for.)
      if (typeof target?.maskBox === 'function' && fillMayMaskBox(snapshot?.source?.type)) {
        let entry = null;
        try { entry = getVault?.()?.list?.().entries.find(row => row.id === snapshot.source.entryId) ?? null; } catch { entry = null; }
        // (An entry that cannot be looked up: masked. Masking more, never less.)
        if (entry === null || [snapshot.source.fields ?? snapshot.source.field].flat().some(field => fillMasksBox(entry, field))) target.maskBox();
      }
      if (!isCardBillingSource(snapshot?.source) || typeof target?.captureReview !== 'function') return null;
      billingPartSources.add(snapshot.source);
      let asked; // (undefined until the box was reviewed: an unreviewed box takes nothing)
      const reviewed = { ...target, captureReview: async (options = {}) => {
        const review = await target.captureReview({ ...options, includePaymentField: true });
        asked = billingBoxPart(await target.addressPart?.() ?? null, review?.ruleEvidence?.targets?.[0]?.addressPart);
        return review;
      } };
      // (The refusal is this op's own, with the next step a card the agent may not read needs: the second review's note B.)
      const refusal = () => {
        let entry = null;
        try { entry = getVault?.()?.list?.().entries.find(row => row.id === snapshot.source.entryId) ?? null; } catch { entry = null; }
        return billingUnsplitReply(entry !== null && agentPageReading(entry, snapshot.source.field) === 'plain');
      };
      return { name, target: reviewed, snapshot, billingRefusal: refusal, billingPart: text => {
        if (asked === undefined || typeof text !== 'string') return null;
        if (asked === null) return text;
        const part = asked.part === null ? null : billingAddressPart(text, asked.part, { countryName: asked.countryName === true });
        if (typeof part !== 'string' || part === '') return null;
        billingWrittenParts.set(snapshot.source, asked.part);
        if (['state', 'country'].includes(asked.part)) {
          const land = asked.part === 'state' ? billingAddressCountryCode(text) : null;
          target.chooseBy?.({ meaning: asked.part, secret, ...(land ? { country: land } : {}) });
        }
        return asked.lines ? part : part.replace(/\n/gu, ', ');
      } };
    },
    async prepare({ transferSession, perform, dispose: cleanup, destination, captureReview, priorWrittenFields = [], billingParts = false, afterDelivery = null, deliveredTo = null }) {
      // SELECTFILL01431: a personal fill pointed at a frame of ANOTHER ORIGIN than the page (a processor's card element)
      // runs only with Site binding off. With it on, a saved value goes to another origin's document only by
      // brokerPrivateFill, whose frame rule judges that document and every frame on the way (fill, frameRefusal below).
      if (siteBinding() && Array.isArray(destination?.frameOrigins) && destination.frameOrigins.some(item => item !== destination.origin)) {
        await cleanup?.();
        return withBrokerDenial({ ok: false, code: 'broker_frame_origin_refused', outcome: 'not_sent', retrySafe: true, secretExposed: false,
          page: destination.origin, frames: destination.frameOrigins.filter(item => typeof item === 'string').slice(0, 8),
          next: 'With Site binding on, write each part into that frame by brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector, frame:{selector, origin}}}.' });
      }
      const token = transferSession ?? api.open().transferSession;
      let session;
      try { session = sessionFor(token); } catch (error) { await cleanup?.(); throw error; }
      session.ephemeral ||= !transferSession;
      const result = await preflight(session, { perform, dispose: cleanup, captureReview, priorWrittenFields, ...(billingParts === true ? { billingParts: true } : {}),
        ...(typeof afterDelivery === 'function' ? { afterDelivery } : {}),
        // URLSEARCH1112: where each of a batch's values went, said by the caller that pinned the boxes (a box in a frame:
        // that frame's own origin). Read only by the after-delivery note in deliver; no review or release reads it.
        ...(typeof deliveredTo === 'function' ? { deliveredTo } : {}) }, destination);
      if (result.transferId) return { ...result, transferSession: result.transferSession ?? token };
      if (!transferSession) { clear(session); sessions.delete(token); }
      return result;
    },
    async discover(command) {
      const session = sessionFor(command.transferSession);
      const origin = safeOrigin(command.source?.origin);
      if (typeof discoverSources !== 'function') fail('broker_discovery_unavailable');
      if (session.sources.size >= 64) fail('broker_transfer_capacity');
      const rows = await discoverSources(command.source);
      try {
        if (session.revoked || sessions.get(command.transferSession) !== session || session.expiresAt <= clock()) fail('broker_transfer_session_invalid');
        if (!Array.isArray(rows) || rows.length > 32) fail('broker_transfer_capacity');
        const accepted = [];
        for (const row of rows) {
          if (row?.origin !== origin || typeof row?.target?.read !== 'function' || !SENSITIVE_KINDS.includes(row?.sensitiveKind)) {
            // One unusable source must not void unrelated valid sources.
            try { await row?.target?.dispose?.(); } catch { /* Never surface adapter text. */ }
            continue;
          }
          accepted.push(row);
        }
        if (session.revoked || sessions.get(command.transferSession) !== session || session.expiresAt <= clock()) fail('broker_transfer_session_invalid');
        const expiresAt = clock() + CHECK_MS;
        if (session.sources.size + accepted.length > 64) fail('broker_transfer_capacity');
        const sources = accepted.map(row => {
          const captureHandle = randomUUID();
          session.sources.set(captureHandle, { ...row, identityId: command.source.identityId, expiresAt, dispose: () => row.target.dispose() });
          return { captureHandle, origin, sensitiveKind: row.sensitiveKind, expiresAt: new Date(expiresAt).toISOString(),
            ...(command.source.identityId === undefined ? {} : { identityId: command.source.identityId }) };
        });
        return { ok: true, sources, scope: 'main-frame', secretExposed: false,
          ...(rows.complete === false ? { complete: false } : {}),
          ...(sources.length === 0 ? { next: `No labelled secret or code display in the main document${rows.complete === false ? '; discovery was bounded' : ''}; name one element with source.selector (it must match exactly one element); a code pasted into another site needs approval in Relay.` } : {}) };
      } catch (error) { await Promise.allSettled((Array.isArray(rows) ? rows : []).map(row => row?.target?.dispose?.())); throw error; }
    },
    async copy(command) {
      const session = sessionFor(command.transferSession);
      if (session.slots.size + session.pending.size + session.active.size >= 64) fail('broker_transfer_capacity');
      // 0.10.14 item 7: a copy button inside a frame (source.frame) gives a value that belongs to the frame's site.
      const source = safeOrigin(command.source?.frame?.origin ?? command.source?.origin);
      const destinationOrigin = safeOrigin(command.destinationOrigin ?? source);
      let target, pinning, reading;
      const operation = { dispose: async () => {
        const pinned = pinning ? await pinning.catch(() => null) : target;
        await pinned?.dispose();
        await reading?.catch(() => {});
      } };
      session.active.add(operation);
      let bytes;
      try {
        if (command.source?.captureHandle !== undefined) {
          const row = session.sources.get(command.source.captureHandle);
          if (!row || row.origin !== source || row.identityId !== command.source.identityId
            || (command.mode !== undefined && command.mode !== 'field') || command.source.selector !== undefined
            || command.source.frame !== undefined || command.source.frameName !== undefined) fail('broker_capture_handle_invalid');
          session.sources.delete(command.source.captureHandle);
          target = row.target;
        } else target = await (pinning = Promise.resolve().then(() => pinSource(command.source)));
        if (session.revoked) fail('broker_transfer_session_invalid');
        const value = await (reading = Promise.resolve().then(() => target.read({ mode: command.mode ?? 'field' })));
        // COPYSTAGE01015: how a copy-button read captured (the event stage, or the clipboard stage), and whether what the
        // click left on the browser's clipboard was emptied. Facts only; a target that says none is the event stage's.
        const copied = command.mode === 'copy-button' && typeof target.captureFacts === 'function' ? target.captureFacts() : null;
        if (typeof value !== 'string' || !value.length || Buffer.byteLength(value) > MAX_BYTES) fail('broker_private_payload_invalid');
        bytes = Buffer.from(value, 'utf8');
        // Concurrent close/expiry must not resurrect a session or payload.
        if (sessions.get(command.transferSession) !== session || session.expiresAt <= clock()) fail('broker_transfer_session_invalid');
        if (session.slots.size + session.pending.size + session.active.size > 64) fail('broker_transfer_capacity');
        const slot = randomUUID();
        const expiresAt = clock() + SLOT_MS;
        session.slots.set(slot, { bytes, source, destinationOrigin, expiresAt });
        bytes = null;
        return { ok: true, slot, sourceOrigin: source, destinationOrigin,
          expiresAt: new Date(expiresAt).toISOString(), secretExposed: false,
          // 0.10.14 item 7: copy-button reads the page's copy event in APC's world; no clipboard is used.
          // COPYSTAGE01015: or, in a browser with no window, that browser's own clipboard, emptied after the capture
          // only while it still holds exactly what was captured (`cleared` says whether it was)
          // (measured on Linux to be the browser's own, never the system's; the stage is offered nowhere else: limit F6).
          systemClipboardUsed: false, ...(command.mode === 'copy-button' ? { captured: copied?.captured === 'clipboard' ? 'clipboard' : 'event',
            ...(typeof copied?.cleared === 'boolean' ? { cleared: copied.cleared } : {}) } : {}) };
      } finally { bytes?.fill(0); session.active.delete(operation); await dispose(operation); }
    },
    async paste(command) {
      const session = sessionFor(command.transferSession);
      const slot = slotFor(session, command.slot);
      const origin = safeOrigin(command.target?.origin);
      if (origin !== slot.destinationOrigin) fail('broker_destination_mismatch');
      const target = await pinTarget(command.target);
      // Reserve before any asynchronous preflight or delivery. A second use
      // cannot race the first, even if the calling transport is concurrent.
      if (session.slots.get(command.slot) !== slot) { await target.dispose(); fail('broker_private_slot_invalid'); }
      session.slots.delete(command.slot);
      const row = { ...slot, dispose: () => target.dispose(),
        captureReview: () => target.captureReview({ redactValues: [row.bytes.toString('utf8')] }),
        perform: async (check, validateReview) => {
        await validateReview();
        await target.validate(); check();
        // 0.10.14 item 8: the scrub learns the pasted value as it is typed (it is never stored), so a page that shows it
        // back is masked for the session. It never leaves the process.
        await target.write(row.bytes.toString('utf8'), { beforeWrite: () => { check.beforeWrite(); try { notePasted(row.bytes.toString('utf8')); } catch { /* the scrub's own note */ } return beforeWrite({ sources: row.destination.sources ?? (row.destination.source ? [row.destination.source] : []) }); }, beforeRelease: check.beforeRelease });
        return { ok: true, pasted: true, secretExposed: false, systemClipboardUsed: false };
      } };
      return preflight(session, row, { action: 'paste', origin, selector: command.target.selector,
        ...(command.target.identityId === undefined ? {} : { identityId: command.target.identityId }),
        source: { kind: 'page', origin: slot.source } });
    },
    async fill(command) {
      const existing = getVault?.()?.list?.().entries?.find(item => item.id === command.entryId);
      if (existing?.type === 'login' && typeof command.field === 'string' && totpSeedFieldOf(existing) === command.field) fail('broker_private_field_invalid');
      if (existing?.type === 'totp-seed') {
        if (command.field !== 'one-time-code') fail('broker_private_field_invalid');
        return api.totpFill(command);
      }
      if (command.field === 'one-time-code' && command.parts === undefined && totpSeedFieldOf(existing) !== null) return api.totpFill(command);
      const session = sessionFor(command.transferSession);
      // OFFFILL1112 Part 2(b): the template form. Its fields are checked here, all of them, before anything else.
      const template = command.parts === undefined ? null : templateOf(command);
      const { entryId } = command, field = template ? template.fields[0] : command.field;
      if (template) for (const part of template.fields.slice(1)) vaultEntry(entryId, part);
      const { vault, entry } = vaultEntry(entryId, field);
      const origin = safeOrigin(command.target?.origin);
      assertBrokerEntrySite(entry, origin, false);
      // LINKTRAPS R2/R7: a target that may sit in a frame is judged by the receiving document once it is pinned (below);
      // the page's own check with binding on applies here only to a target in the page itself.
      const framed = command.target?.frame !== undefined || command.target?.field !== undefined;
      if (!framed && siteBinding() && transferMode() === 'off' && entry.agentOrigin === true && brokerSavedOrigin(entry.origin) !== origin) {
        return withBrokerDenial({ ok: false, code: 'broker_origin_mismatch', outcome: 'not_sent', retrySafe: true, secretExposed: false });
      }
      if (!framed) assertBrokerEntrySite(entry, origin, siteBinding());
      const expiryParts = template ? null : composedExpiry(entry, field);
      if (template) { if (!template.fields.every(part => entry.fields.some(row => row.label === part))) fail('broker_field_absent'); }
      else if (!expiryParts && !entry.fields.some(row => row.label === field)) fail('broker_field_absent');
      const revision = JSON.stringify(entry);
      const redactValues = vault.reviewRedactions?.(entryId) ?? [];
      const validateSource = () => {
        const current = vaultEntry(entryId, field);
        if (current.vault !== vault || JSON.stringify(current.entry) !== revision) fail('broker_entry_changed');
        return current;
      };
      const target = await pinTarget(command.target);
      // SELECTFILL01431: where the box is a dropdown, its option is chosen by what the saved field means (an expiry year
      // saved as 2028 chooses the option shown as 28).
      // (Ruling 1: a value the agent may not read is never chosen from a page's own custom list.)
      if (!template) target.chooseBy?.({ meaning: personalSelectMeaning(entry.confirmedFields?.[field] ?? field), secret: expiryParts ? expiryParts.some(part => neverIntoCustomList(entry, part)) : neverIntoCustomList(entry, field) });
      // (FRICTION23 D9: the box of a value the agent may not read is masked in every page read, whatever the box is named.)
      if ((template?.fields ?? expiryParts ?? [field]).some(part => fillMasksBox(entry, part))) target.maskBox?.();
      // LINKTRAPS EF1 (a reviewer ruling F1, 2 Dec 2026, scoped to Site binding ON; the owner, 17 Nov: "If it's off, it's
      // off"): a secret is released to the document that receives the keystrokes. With binding on, that frame's own origin
      // must be the entry's saved site as the page's must. With binding off there is no origin gate, but an entry's site
      // lock is checked against the receiving frame's origin too.
      const inFrame = typeof target.frameOrigin === 'string';
      const receiving = inFrame ? target.frameOrigin : origin;
      const frameRefusal = current => {
        if (!inFrame) {
          // A target in the page itself: the page's own checks, as before (deferred above only while it could be a frame's).
          if (framed) {
            if (siteBinding() && transferMode() === 'off' && current.agentOrigin === true && brokerSavedOrigin(current.origin) !== origin) {
              return withBrokerDenial({ ok: false, code: 'broker_origin_mismatch', outcome: 'not_sent', retrySafe: true, secretExposed: false });
            }
            assertBrokerEntrySite(current, origin, siteBinding());
          }
          return null;
        }
        try { assertBrokerEntrySite(current, receiving, false); }
        catch (error) { if (error?.code === 'broker_site_locked') return withBrokerDenial({ ok: false, code: 'broker_site_locked', outcome: 'not_sent', retrySafe: true, secretExposed: false }); throw error; }
        if (!siteBinding()) return null;
        // R2: an agent-made entry fills only its exact saved origin, now the receiving document's.
        if (transferMode() === 'off' && current.agentOrigin === true && brokerSavedOrigin(current.origin) !== receiving) {
          return withBrokerDenial({ ok: false, code: 'broker_origin_mismatch', outcome: 'not_sent', retrySafe: true, secretExposed: false });
        }
        const saved = brokerSavedOrigin(current.origin);
        // R1/R3/R7-R9: the receiving document is the saved site, and every document above it (the page, then each frame
        // holding the next) is on the saved site's own site; or the page is one a PERSON listed for this entry and this
        // receiving origin (the vault's approved relationships), with the frames between on the saved site's own site.
        const above = Array.isArray(target.frameChain) ? target.frameChain.slice(0, -1) : [origin];
        const ownSite = item => saved !== null && saved !== undefined && brokerSite(item) === brokerSite(saved);
        const listed = (Array.isArray(current.allowedRelationships) ? current.allowedRelationships : [])
          .some(pair => pair?.pageOrigin === origin && pair?.frameOrigin === receiving);
        if (saved !== null && saved !== undefined && sameBrokerSite(current.origin, receiving)
          && (above.every(ownSite) || (listed && above.slice(1).every(ownSite)))) return null;
        const where = `The box is in a frame of ${receiving} on a page of ${origin}${above.length > 1 ? ` (frames on the way: ${above.slice(1).join(' > ')})` : ''}`;
        return withBrokerDenial({ ok: false, code: 'broker_frame_origin_refused', outcome: 'not_sent', retrySafe: true, secretExposed: false,
          page: origin, frame: receiving,
          message: `${where}; with Site binding on, a saved value goes only to its own site's document, inside its own site's pages (or a page a person listed for this entry). Nothing was typed.` });
      };
      { const refused = frameRefusal(entry); if (refused) { await target.dispose(); return refused; } }
      const row = { redactValues, validateSource, billingParts: true, dispose: () => target.dispose(), captureReview: options => {
        const current = vault.list().entries.find(entry => entry.id === entryId);
        const safeRedactions = current?.siteLocked === true ? [] : redactValues;
        const beforeRelease = () => siteLockDecision(vault.list().entries.find(entry => entry.id === entryId), undefined);
        if (safeRedactions.length) beforeRelease();
        return target.captureReview({ ...options, redactValues: safeRedactions, beforeRelease });
      },
        perform: async (check, validateReview) => {
        await validateReview();
        await target.validate(); check();
        await refreshSiteLocks(row.destination, row.context?.ruleEvidence); check();
        const current = validateSource();
        assertBrokerEntrySite(current.entry, origin, framed ? false : siteBinding());
        { const refused = frameRefusal(current.entry); if (refused) return refused; }
        // LINKTRAPS (2 Dec 2026): a secret is never typed into a form the post-fill guard will refuse to send (the agent's
        // eval ran on this document first and the form sends by script): refused here, before any value is released.
        if ((template?.fields ?? [field]).some(part => privateFieldIsSecret(current.entry, part)) && await target.agentEvalTaint?.() === true) return agentEvalUntypedRefusal();
        // No value is retrieved until the test and target checks pass.
        const releaseTo = siteLockPageDestination(origin, row.context?.ruleEvidence?.targets?.[0]);
        // (Ruling 9: a composed expiry's month and year are released together and typed as one, in the box's own shape.
        // One release site for both ways, the audited one: tests/sitelock35-release-static.test.mjs counts them.)
        const pattern = expiryParts ? await target.expiryPattern?.() ?? 'MM/YY' : null;
        if (expiryParts) check();
        // (The attack's F3: a state going into a dropdown is read with the SAME record's saved country, "WA" being
        // Washington or Western Australia by the address's own country. Released beside the state at the same site, used
        // only to choose the option, never written.)
        const countryLabel = !template && !expiryParts && current.entry.type === 'address' && personalSelectMeaning(field) === 'state' && await target.isDropdown?.() === true
          ? current.entry.fields.map(item => item.label).find(label => label !== field && personalSelectMeaning(label) === 'country') ?? null : null;
        if (countryLabel !== null) check();
        // FRICTION23 (the routing seat's ruling 1, 5 Dec 2026): a card's one-line billing address into a box that asks
        // for ONE part of an address (a ZIP, a city, a state, a street) writes only that part, by the personal fill's own
        // splitter. A text that does not split plainly, or has no such part, is refused with the route that does write
        // it; the whole line never goes into a part's box. A box that asks for no part of an address takes the line, as
        // before.
        // (The non-author review's F1: the part is the broker's box reader's, else the page evidence's reading of the
        // box's own words, "postalCode", "ZIP / Postal code", "City / Town", "address1"; that evidence crosses the
        // account lane too, where no reader runs on this side. A box that asks for several parts at once, or a part no
        // split gives, takes nothing: refused before the value is released.)
        const billingField = !template && !expiryParts && current.entry.type === 'card' && personalFieldMeaning('card', field) === 'billing address';
        const billingBox = billingField ? await target.addressPart?.() ?? null : null;
        const billingAsk = billingField ? billingBoxPart(billingBox, row.context?.ruleEvidence?.targets?.[0]?.addressPart) : null;
        const billingPart = billingAsk?.part ?? null;
        if (billingBox !== null) check();
        // (The review's N3: a card whose billing address the agent may not read lists no such value: the refusal's next says so.)
        const billingUnsplit = () => billingUnsplitReply(agentPageReading(current.entry, field) === 'plain');
        if (billingAsk !== null && billingPart === null) return billingUnsplit();
        const released = [...(template?.fields ?? expiryParts ?? [field]), ...(countryLabel === null ? [] : [countryLabel])].map(part => releaseBrokerValue(vault, entryId, part, releaseTo));
        if (countryLabel !== null) {
          const country = released.pop();
          target.chooseBy?.({ meaning: 'state', secret: neverIntoCustomList(current.entry, field), ...(typeof country === 'string' && country.trim() !== '' ? { country: country.slice(0, 64) } : {}) });
        }
        // (A template: the literal text and the released values, joined here, inside the broker, in the order given.)
        if (template && !released.every(item => typeof item === 'string')) { released.fill(null); return withBrokerDenial({ ok: false, code: 'broker_field_absent', outcome: 'not_sent', retrySafe: false, secretExposed: false }); }
        let value = template ? template.items.map(item => (typeof item === 'string' ? item : released[template.fields.indexOf(item.field)])).join('')
          : expiryParts ? composeExpiry(released[0], released[1], pattern) : released[0];
        if (template) released.fill(null);
        if (expiryParts && value === null) return withBrokerDenial({ ok: false, code: 'broker_expiry_unreadable', outcome: 'not_sent', retrySafe: false, secretExposed: false });
        if (billingPart !== null) {
          const part = billingAddressPart(value, billingPart, { countryName: billingAsk.countryName === true });
          const land = billingPart === 'state' ? billingAddressCountryCode(value) : null;
          value = null; released.fill(null);
          if (typeof part !== 'string' || part === '') return billingUnsplit();
          if (['state', 'country'].includes(billingPart)) target.chooseBy?.({ meaning: billingPart, secret: neverIntoCustomList(current.entry, field), ...(land ? { country: land } : {}) });
          // (One box for the whole street: its two lines, on lines where the box takes lines.)
          value = billingAsk.lines ? part : part.replace(/\n/gu, ', ');
        }
        let word = null;
        try {
          // (FRICTION23 D9 round 2, the verify's F1: where this box takes ONE part of a card's billing address, the write
          // says which, by name, so the owner registers that part with the reply scrub and never a part no box took.)
          const writeSources = (row.destination.sources ?? (row.destination.source ? [row.destination.source] : [])).map(source => (billingPart === null ? source : { ...source, billingPart }));
          await target.write(value, { beforeWrite: () => { check.beforeWrite(); return beforeWrite({ sources: writeSources }); }, beforeRelease: check.beforeRelease, ...(template ? { place: 'start' } : {}) });
          // BROKERLEARN28: once written, what the field holds a moment later, one word (exact, reformatted, different,
          // lost), never the value; a read-back that cannot answer says nothing and fails nothing.
          // (LOSTWRITE01431 round 4: read back by the table's row for the saved field this write released: a billing address's
          // one part by that part, a composed expiry as an expiry, any other by its field's own name; unknown is exact.)
          const keptKind = template ? 'prefix' : billingPart !== null ? keptKindOf(billingPart) : expiryParts ? 'expiry' : keptKindOf(field, value);
          try { word = await target.readBack?.(value, { beforeRelease: check.beforeRelease, kind: keptKind }); } catch { word = null; }
        } catch (error) {
          // SELECTFILL01431: no single option of the dropdown is the value: said as that, with the options; nothing written.
          const choice = brokerChoiceRefusal(error);
          if (choice) return choice;
          throw error;
        } finally { value = null; }
        // SELECTFILL01431 (addendum 2): a dropdown the page put back is never reported as filled. LOSTWRITE01431: nor is any
        // other box the page emptied or put other text in a moment after the write (the read-back's lost or different);
        // 'reformatted' (the same letters and digits in the page's own shape, Stripe's "11 / 29") stays filled.
        if (['lost', 'different'].includes(word)) {
          const notKept = target.wroteChoice?.() === true ? brokerNotStuckReply({ checked: word }) : brokerNotKeptReply({ checked: word });
          return { ...notKept, systemClipboardUsed: false, ...(inFrame ? { receivedBy: receiving, onPage: origin } : {}) };
        }
        // OFFFILL1112 Part 2(b): a template's reply says where the text went and shows it with each saved value as its
        // field's name. `kept` only when the read-back found it once at the start with the body's own text after it.
        if (template) {
          return { ok: true, filled: true, placed: 'start', ...(word === 'exact' ? { kept: true, checked: 'exact' } : { confirmed: false }),
            fields: [...template.order], template: template.shown, secretExposed: false, systemClipboardUsed: false,
            ...(inFrame ? { receivedBy: receiving, onPage: origin } : {}) };
        }
        if (!template && field === 'Password') passwordTypedAt.set(entryId, { origin: receiving, at: clock() });
        return { ok: true, filled: true, secretExposed: false, systemClipboardUsed: false,
          // LINKTRAPS (ruling F1): the reply names the origin that received the value when it is a frame's, not the page's.
          ...(inFrame ? { receivedBy: receiving, onPage: origin } : {}),
          ...(['exact', 'reformatted', 'different', 'lost'].includes(word) ? { checked: word } : {}) };
      } };
      // EDGEFRAMES EF6 release step (ATTACK-EDGE-FRAMES.md R2/R8): the reviewer, the person and the reply that waits for
      // them name the receiving document (and every frame on the way to it) beside the top page, whenever the box is in
      // a frame. Read from the pinned target's own documents (R1), never from the caller's words.
      const embedded = inFrame ? [...new Set([...(Array.isArray(target.frameChain) ? target.frameChain.slice(1) : []), receiving])]
        .filter(item => typeof item === 'string' && item !== origin).slice(0, 8) : [];
      return preflight(session, row, { action: 'fill', origin, selector: command.target.selector,
        // (OFFFILL1112 Part 2(b): the person's request names every field a template writes, in the order it names them.)
        ...(template ? { fields: [...template.fields] } : {}),
        ...(embedded.length ? { frameOrigins: embedded } : {}),
        ...(command.target.identityId === undefined ? {} : { identityId: command.target.identityId }),
        // (Ruling 9: a composed expiry is one source holding both parts, as the personal fill's composed row is.)
        // (A template is one source too, holding every field it names: one decision for the whole write.)
        source: template ? { ...brokerVaultSource(entry, field, origin), fields: [...template.fields] }
          : pinnedCardSource(expiryParts ? brokerVaultFieldsSource(entry, expiryParts, origin) : brokerVaultSource(entry, field, origin)) });
    },
    async totpFill(command) {
      const session = sessionFor(command.transferSession);
      const vault = getVault();
      if (!vault?.isOpen) fail('broker_locked');
      const entry = vault.list().entries.find(item => item.id === command.entryId);
      if (!entry || (entry.type !== 'totp-seed' && totpSeedFieldOf(entry) === null)) fail('broker_entry_invalid');
      const origin = safeOrigin(command.target?.origin);
      const receivingOrigin = safeOrigin(command.target?.frame?.origin ?? origin);
      // A login's own code goes to the login's saved site, or where its password has just been typed under every gate of a
      // password (a sign-in host of the same organisation); a separate entry's code to the site of that entry, as before.
      const follows = entry.type === 'login' && codeMayFollow(entry.id, receivingOrigin);
      if (!follows && !(entry.type === 'login' ? brokerSavedOrigin(entry.origin) === receivingOrigin : totpOriginAllowed(entry.origin, receivingOrigin))) fail('broker_origin_mismatch');
      // Cross-origin provider sign-in destinations are admitted only from the
      // descriptor's exact loginOrigins. Keep the vault's site-lock decision,
      // but do not let the global Site binding reject this explicit provider
      // relationship; ordinary non-provider TOTP fills retain exact binding.
      const crossProvider = brokerSavedOrigin(entry.origin) !== receivingOrigin;
      assertBrokerEntrySite(entry, receivingOrigin, crossProvider ? false : siteBinding());
      // The browser port accepts either a selector or a field name, not both.
      // TOTP callers provide the exact selector for the one-time-code box.
      const target = await pinTarget(command.target);
      // The document that RECEIVES the keystrokes decides (a frame inside a frame, a box found by its name in a frame),
      // as for a password; with Site binding on, every document above it is on the saved site too.
      if (typeof target.frameOrigin === 'string') {
        const above = Array.isArray(target.frameChain) ? target.frameChain.slice(0, -1) : [origin];
        if (target.frameOrigin !== receivingOrigin && !(entry.type === 'login' && codeMayFollow(entry.id, target.frameOrigin)) && brokerSavedOrigin(entry.origin) !== target.frameOrigin
          || siteBinding() && !above.every(item => brokerSite(item) === brokerSite(entry.origin))) { await target.dispose(); fail('broker_origin_mismatch'); }
      }
      const config = totpEntry(vault, command.entryId);
      const revision = JSON.stringify(config.entry);
      const currentConfig = () => {
        const current = totpEntry(vault, command.entryId);
        if (JSON.stringify(current.entry) !== revision) fail('broker_entry_changed');
        return current;
      };
      const row = {
        totpTarget: true,
        redactValues: [],
        validateSource: currentConfig,
        dispose: () => target.dispose(),
        captureReview: options => target.captureReview({ ...options, redactValues: [] }),
        perform: async (check, validateReview) => {
          await validateReview();
          await target.validate(); check();
          let code = null;
          let seed = null;
          try {
            // The seed is revealed only after the ordinary transfer gate has
            // cleared, and is immediately discarded after deriving the code.
            let remaining = secondsRemaining({ period: config.period ?? 30 }, clock());
            if (remaining < 5) {
              await sleep(Math.max(1, remaining * 1000 + 50));
              check();
            }
            const current = currentConfig();
            seed = vault.revealValue(command.entryId, current.seedField, undefined, TOTP_SEED_DERIVE);
            let parsed;
            try { parsed = parseTotpSeed(seed); } catch { seed = null; return { ok: false, code: 'broker_totp_unconfigured', outcome: 'not_sent', retrySafe: false, secretExposed: false }; }
            const effective = { ...current, digits: current.digits ?? parsed.digits, period: current.period ?? parsed.period, algorithm: current.algorithm ?? parsed.algorithm };
            const now = clock();
            const periodStart = Math.floor(now / 1000 / effective.period);
            const reservation = `${command.entryId}\u0000${periodStart}`;
            if (totpPeriodsTyped.has(reservation)) return { ok: false, code: 'broker_totp_replay', outcome: 'not_sent', retrySafe: false, secretExposed: false };
            code = totpCode(seed, now, { digits: effective.digits, period: effective.period, algorithm: effective.algorithm });
            // Reserve before the browser write. A thrown write is ambiguous and
            // therefore cannot cause a second attempt with this code.
            totpPeriodsTyped.add(reservation);
            await target.write(code, { beforeWrite: () => { check.beforeWrite(); return beforeWrite({ sources: [{ kind: 'vault', type: entry.type, entryId: command.entryId, field: 'one-time-code', origin: receivingOrigin }] }); }, beforeRelease: check.beforeRelease });
            let word = null;
            try { word = await target.readBack?.(code, { beforeRelease: check.beforeRelease, kind: 'exact' }); } catch { word = null; }
            if (['lost', 'different'].includes(word)) return { ...brokerNotKeptReply({ checked: word }), systemClipboardUsed: false };
            return { ok: true, filled: true, secretExposed: false, systemClipboardUsed: false };
          } finally { code = null; seed = null; }
        }
      };
      return preflight(session, row, { action: 'fill', origin, selector: command.target.selector,
        source: entry.type === 'login' ? brokerVaultSource(entry, 'one-time-code', receivingOrigin)
          : { kind: 'vault', type: entry.type, entryId: command.entryId, field: 'one-time-code', origin: receivingOrigin } });
    },
    async store(command) {
      const session = sessionFor(command.transferSession);
      const slot = slotFor(session, command.slot);
      const { vault, entry } = vaultEntry(command.entryId, command.field, { storing: true });
      // The caller, not the person, chooses this label. Neither a site match nor
      // a replacement revision authorizes turning a blind copy into a card part.
      if (entry.type === 'card') fail('broker_private_field_invalid');
      // Inbound storage does not need a sobriety quiz. It cannot alter release
      // metadata or silently overwrite a field; all imported bytes are protected.
      if (!sameBrokerStoreSite(entry.origin, slot.source)) {
        const error = new BrokerReferenceError('broker_destination_mismatch');
        const source = URL.canParse(slot.source) ? new URL(slot.source) : null;
        if (source?.protocol === 'http:') {
          source.protocol = 'https:';
          if (sameBrokerStoreSite(entry.origin, source.origin)) error.reason = 'https_required';
        }
        throw error;
      }
      const exists = entry.fields.some(field => field.label === command.field);
      if (exists && (command.replace !== true || typeof command.expectedModifiedAt !== 'string'
        || command.expectedModifiedAt !== entry.modifiedAt)) fail('broker_private_replace_required');
      if (slot.bytes.toString('utf8').length > 8_192) fail('broker_private_payload_invalid');
      session.slots.delete(command.slot);
      try {
        if (exists) vault.updateField(entry.id, command.field, slot.bytes.toString('utf8'), { secret: true });
        else vault.addFieldToEntry(entry.id, { label: command.field, value: slot.bytes.toString('utf8'), secret: true });
        vault.markCapturedField?.(entry.id, command.field, slot.source);
        await vault.save();
        return { ok: true, stored: true, secretExposed: false, systemClipboardUsed: false };
      } catch (error) {
        if (error?.code === 'vault_fenced') return { ok: false, code: 'vault_fenced', outcome: 'refused', retrySafe: false,
          error: 'The vault fence refused the save. Capture a new value after the holder finishes.' };
        return { ok: false, code: 'broker_private_store_failed', outcome: 'unknown', retrySafe: false,
          error: 'Storage could not be confirmed. Inspect the vault entry before repeating the import.' };
      }
      finally { wipe(slot); }
    },
    async complete(command) {
      if (Object.hasOwn(command, 'pin')) fail('broker_pin_agent_input_forbidden');
      const session = sessionFor(command.transferSession);
      const row = session.pending.get(command.transferId);
      if (!row) fail('broker_transfer_invalid');
      // The first completion call receives the stored delivery receipt. Only a later identical
      // call is a replay, so the record does not call the first answer a repeat.
      if (row.completed && command.cancel !== true) {
        const repeated = row.completionReturned === true;
        row.completionReturned = true;
        return { ...row.completed, ...(repeated && row.completed.ok === true ? { repeated: true } : {}) };
      }
      if (row.parked) {
        if (command.cancel === true) { row.cancelled = true; session.pending.delete(command.transferId); dispose(row); return {ok: false, code: 'broker_transfer_cancelled'}; }
        if (!row.completed) return {ok: false, code: row.humanRelay ? 'broker_relay_required' : 'broker_approval_pending',
          transferId: command.transferId, expiresAt: new Date(row.expiresAt).toISOString(), next: 'brokerTransferComplete', secretExposed: false};
        return row.completed;
      }
      if (row.humanRelay) fail('broker_human_approval_private');
      if (command.cancel === true) {
        row.cancelled = true; session.pending.delete(command.transferId); dispose(row);
        return { ok: false, code: 'broker_transfer_cancelled', secretExposed: false };
      }
      let pin, mode;
      try {
        pin = pins(); mode = transferMode();
        if (typeof pin?.required !== 'boolean' || !['approval', 'sobriety', 'pin', 'off'].includes(mode)
          || pin.required !== (mode === 'pin')) throw new Error();
      }
      catch { session.pending.delete(command.transferId); dispose(row); fail('broker_settings_unavailable'); }
      if (!policyMatches(row)) {
        session.pending.delete(command.transferId); dispose(row); fail('broker_transfer_policy_changed');
      }
      // CARDPOPUP1017: the host's proof for THIS transfer is its person's yes, taken as the Relay's confirmation is.
      // Anything else in relayApproved approves nothing, as before; the transfer stays held.
      if (hostAsks(row) && !row.relayApproved && hostKey !== null && typeof command.relayApproved === 'string') {
        const given = Buffer.from(command.relayApproved, 'utf8'), wanted = Buffer.from(hostCardMac(hostKey, 'yes', command.transferId), 'utf8');
        if (given.length === wanted.length && timingSafeEqual(given, wanted)) await api.relayApprove({ transferId: command.transferId, confirmationVerified: true });
      }
      if (waitingForPrivateDecision(row) && !row.relayApproved) return relayRequired(command.transferId, row);
      // Consume before verification, human interaction, or dispatch. A forged
      // approved flag is ignored; only the private terminal relay can approve.
      session.pending.delete(command.transferId);
      session.running = true;
      session.active.add(row);
      try {
        // A settings change or session revocation cannot authorize the older
        // transaction. run rechecks around the reviewer and terminal approval.
        try {
          const latest = pins();
          if (sessions.get(command.transferSession) !== session || session.expiresAt <= clock()
            || latest.required !== pin.required || (latest.revision ?? null) !== row.pinRevision
            || transferMode() !== row.mode) throw new Error();
        } catch { dispose(row); fail('broker_transfer_policy_changed'); }
        const result = await start(row, session);
        if (!row.parked && !session.revoked) {
          row.completed = result; row.expiresAt = clock() + RECEIPT_MS;
          row.completionReturned = true;
          session.pending.set(command.transferId, row);
        }
        return result;
      } finally {
        session.running = false;
        session.active.delete(row);
        if (session.ephemeral && !row.parked && !row.completed) { clear(session); sessions.delete(command.transferSession); }
      }
    },
  };
  // All API refusals, including thrown validation errors, carry fixed recovery
  // guidance. Preserve synchronous session APIs and the original error codes.
  for (const [name, method] of Object.entries(api)) {
    const refused = error => {
      throw brokerSafeError(error);
    };
    const said = reply => hostCardWords(withBrokerDenial(reply)); // CARDPOPUP1017
    api[name] = (...args) => {
      try {
        const result = method(...args);
        return result?.then ? result.then(said, refused) : said(result);
      } catch (error) { return refused(error); }
    };
  }
  return api;
}
