// Personal release policy consumes only vault descriptors and pinned targets.
// Caller-provided record roles, labels and destinations never grant permission.
import { personalFieldMeaning } from './apc-broker-personal.mjs';
import { CARD_EXPIRY, PERSONAL_ENTRY_SCHEMAS, personalFieldChoices, personalNameLabels } from './apc-broker-personal.mjs';
import { PROFILE_ADDRESS_LABELS, PROFILE_TYPE } from './pure/profile-schema.mjs';
import { brokerSavedOrigin, brokerSite } from './apc-broker-site.mjs';
import { brokerDomainRisk } from './apc-broker-sobriety.mjs';

const result = (status, reason) => Object.freeze({ status, reason });
// Only the private and personal card adapters request payment-field evidence
// AND pass a page destination to vault release. A generic reference, even to
// the same field, does neither. This marker cannot come from a JSON command.
const pinnedCard = Symbol('pinned card fill');
export const pinnedCardSource = source => source.type === 'card' && source.captured === true
  ? { ...source, [pinnedCard]: true } : source;
// CARDFIX1212: the meaning a person confirmed for this one field (the source carries one field), when the vault says the
// confirmation still stands for the value it confirmed; else null, and the label is read as before.
const confirmedMeaningOf = source => source?.confirmed === true && typeof source.field === 'string'
  && typeof source.confirmedMeaning === 'string' && (PERSONAL_ENTRY_SCHEMAS[source.type]?.fields.includes(source.confirmedMeaning)
    || (source.type === 'card' && source.confirmedMeaning === CARD_EXPIRY))
  ? source.confirmedMeaning : null;
const sourcesOf = destination => destination?.sources ?? (destination?.source ? [destination.source] : []);
const exact = (a, b) => brokerSavedOrigin(a) !== null && brokerSavedOrigin(a) === brokerSavedOrigin(b);
// PROFILES35 (owner's Profiles page, 12 Nov): an email item and a phone item are an address's own email and phone, held
// alone; they take an address's rules.
export const ADDRESS_LIKE_TYPES = Object.freeze(new Set(['address', 'email', 'phone']));
const fieldsOf = source => Array.isArray(source?.fields) ? source.fields : [source?.field];
// FRICTION23 (the owner's mail report of 4 Dec 2026, item 2; the row: "the card's billing address is an address"; the
// routing seat's ruling of 5 Dec, 06:08Z): a CARD source whose EVERY field means "billing address" is judged as an
// address is. The agent may already read that text (CARD_READABLE_MEANINGS below) and type it into any box itself; and
// the payment gate refused a card source into any box named zip or postal, and the whole card fill with it, so a card's
// own billing ZIP could never be written. A source with any other field of a card (its number, security code, expiry
// or holder, alone or beside the billing address) keeps the card's gate exactly as it was: a number or a code never goes
// into an address's box. A billing address stored blind is still refused first (captured), and a site lock still decides
// where it may go. Decided from the vault's own descriptor, as everything here is.
export const isCardBillingSource = source => source?.type === 'card' && fieldsOf(source).length > 0
  && fieldsOf(source).every(field => personalFieldMeaning('card', field) === 'billing address');
export const isAddressLikeSource = source => ADDRESS_LIKE_TYPES.has(source?.type) || isCardBillingSource(source);
export const isWalletSource = source => ['card', 'bank-account', 'crypto-wallet'].includes(source?.type) && !isCardBillingSource(source);
const isPersonal = source => source?.type === 'card' || isAddressLikeSource(source);
const savedMerchant = (source, origin) => {
  try {
    const saved = new URL(source.origin), page = new URL(origin);
    const host = saved.hostname.replace(/^www\./u, '');
    return saved.protocol === 'https:' && page.protocol === 'https:' && saved.port === page.port
      && brokerSite(saved.origin) === brokerSite(page.origin)
      && (page.hostname.replace(/^www\./u, '') === host || page.hostname.endsWith(`.${host}`));
  } catch { return false; }
};
const relationships = (source, origin, target) => (source.allowedRelationships ?? []).some(pair =>
  exact(pair.pageOrigin, origin) && exact(pair.frameOrigin, target.origin)
  && Array.isArray(pair.formOrigins)
  && target.forms.every(form => pair.formOrigins.some(saved => exact(saved, form.origin))));

// AGENTPAYS01431: siteRisks false (the person's payment site check off, the agent pays) skips only the checks that judge
// the SITE (international and lookalike names, a form posting to another site). Every check of the FIELD and the FORM
// still runs, for every field, and a form that would post over plain http is refused whatever the setting.
export function assessPersonalTierOne(destination, evidence, includeWallet = false, { siteRisks = true } = {}) {
  const sources = sourcesOf(destination);
  const eligible = includeWallet ? source => isWalletSource(source) || isAddressLikeSource(source) : isPersonal;
  if (!sources.some(eligible)) return null;
  const targets = evidence?.targets;
  if (destination?.action !== 'fill' || !sources.length || !sources.every(eligible)
    || !Array.isArray(targets) || targets.length !== sources.length || targets.length > 64
    || (destination.fieldCount !== undefined && destination.fieldCount !== targets.length)) {
    return result('escalate', 'target_evidence_unavailable');
  }
  let payment = false, unapproved = false;
  for (let index = 0; index < sources.length; index++) {
    const source = sources[index], target = targets[index];
    if (source.kind !== 'vault' || source.agentOrigin === true) return result('escalate', 'agent_provided_origin');
    // CARDALIAS: a field of the type's declared meaning (its schema name, a spelling of it, or a declared alias such as
    // the app's cc-number); anything else is not a credential field.
    // Existing saved card parts are usable without re-identification only at the
    // payment gate, which checks the box below. Keep the old refusal on legacy
    // transfers (no payment field evidence), billing addresses and other types.
    const meanings = fieldsOf(source).map(field => (field === source.field ? confirmedMeaningOf(source) : null) ?? personalFieldMeaning(source.type, field, source.confirmedParts));
    if (!meanings.length || meanings.some(meaning => meaning === null
      || (includeWallet && source.type === 'crypto-wallet' && !['network', 'public address'].includes(meaning)))
      || (source.captured === true && source.confirmed !== true
        && (!includeWallet || source.type !== 'card' || source[pinnedCard] !== true || meanings.includes('billing address')))) {
      return result('escalate', source.type === 'card' && !isCardBillingSource(source) ? 'saved_field_unconfirmed' : 'non_credential_field');
    }
    if (!target || target.writable !== true || !exact(destination.origin, target.topOrigin)
      || !destination.origin.startsWith('https://')) return result('escalate', 'target_evidence_unavailable');
    // Addresses are deliberately independent of page frame and form routes.
    if (isAddressLikeSource(source)) {
      // FRICTION23 (the non-author review's F1 and F8, 5 Dec 2026): a card's billing address is free of the card gate's
      // approval, frame, form and route checks, and keeps its checks of the BOX. It never goes into a password, a
      // username, a secret or a one-time-code box, into a box that says another payment field (a card number, a security
      // code), or into a box that says something unrelated (a search, a comment, a promo code): the card gate refused all
      // of these. A box named zip or postal, which that gate also called unrelated, takes it only where the box asks for
      // one part of an address (addressPart: the page reading, or the personal fill's own plan), and the fill then writes
      // that part alone. Read from whatever evidence the pinned box gave; a box that said nothing is as it was.
      if (isCardBillingSource(source) && (['password', 'username', 'secret', 'one-time-code'].includes(target.kind)
        || (target.paymentField && target.paymentField !== 'billing address'
          && !(target.paymentField === 'unrelated' && typeof target.addressPart === 'string')))) return result('escalate', 'non_credential_field');
      continue;
    }
    payment = true;
    if (includeWallet) {
      const field = target.paymentField;
      const composedExpiry = source.type === 'card' && ((field === 'expiry' && meanings.length === 2
        && meanings.includes('expiry month') && meanings.includes('expiry year'))
        || (['expiry month', 'expiry year'].includes(field) && meanings.length === 1 && meanings[0] === 'expiry'));
      if (field && !composedExpiry && !meanings.every(meaning => meaning === field)) return result('escalate', 'non_credential_field');
      if (['password', 'username', 'secret', 'one-time-code'].includes(target.kind)
        && !(source.type === 'card' && field === 'security code' && ['password', 'one-time-code'].includes(target.kind)))
        return result('escalate', 'non_credential_field');
    }
    if (!brokerSavedOrigin(target.origin) || !target.origin.startsWith('https://')
      || !Array.isArray(target.forms) || (!target.forms.length && target.formless !== true)) return result('escalate', 'form_unavailable');
    for (const current of [destination.origin, target.origin, ...target.forms.map(form => form?.origin)]) {
      let host;
      try { host = new URL(current).hostname; } catch { return result('escalate', 'site_unknown'); }
      if (!siteRisks) continue;
      if (host.split('.').some(label => label.startsWith('xn--'))) return result('escalate', 'internationalized_domain');
      const risk = brokerDomainRisk(source.origin ?? destination.origin, current);
      if (['internationalized_domain', 'lookalike_domain'].includes(risk)) return result('escalate', risk);
    }
    // Even a remembered relationship cannot authorize an unrelated form action.
    if (target.forms.some(form => !exact(form?.origin, destination.origin) && !exact(form?.origin, target.origin))) {
      if (siteRisks) return result('escalate', 'cross_site_form_action');
      if (target.forms.some(form => !`${form?.origin ?? ''}`.startsWith('https://'))) return result('escalate', 'insecure_form_action');
    }
    if (!relationships(source, destination.origin, target)
      && !(savedMerchant(source, destination.origin) && exact(target.origin, destination.origin))) unapproved = true;
  }
  return unapproved ? result('escalate', 'payment_destination')
    : result('pass', payment ? 'personal_payment' : 'personal_address');
}

export function brokerPersonalHumanOnlyReason(destination, evidence) {
  const assessed = assessPersonalTierOne(destination, evidence);
  return !assessed || assessed.status === 'pass' || assessed.reason === 'payment_destination' ? null : assessed.reason;
}

export function brokerPersonalRememberCandidate(destination, evidence) {
  const sources = sourcesOf(destination);
  if (assessPersonalTierOne(destination, evidence)?.reason !== 'payment_destination'
    || !sources.every(source => source.type === 'card' && source.canRemember !== false) || new Set(sources.map(source => source.entryId)).size !== 1) return null;
  const relationships = evidence.targets.map(target => ({ pageOrigin: destination.origin, frameOrigin: target.origin,
    formOrigins: [...new Set(target.forms.map(form => form.origin))].sort() }));
  return Object.freeze({ origin: destination.origin, entryId: sources[0].entryId, relationships });
}

// AGENTADDR01431 (owner, 4 Dec 2026: "isn't it overly precautious to be hiding addresses in the broker ... I would much
// rather, like, one universal checkbox hide this entire address from the agent on an address by address basis rather than
// individual fields being locked or revealed"). What an agent may READ of a saved entry, decided from the vault's own
// descriptor and nothing a caller says: an address, an email or a phone item's fields, and a profile's home and work
// address (the routing seat's ruling of 4 Dec), unless the person turned "Hide from agent" on for that entry. A field's
// protected flag decides nothing here. Left unread, as before this change:
//   - an entry the person hid, and one with a site lock (the lock says where its values may go; a reply is not that site);
//   - a label with no declared meaning for its type (a custom field), and a meaning two labels are tied for (the
//     filler fills neither, personalFieldChoices);
//   - a field stored blind from a page (capturedFields: the agent never saw that value, and reading it here would show it);
//   - everything else of a profile, and every other type (cards, bank accounts, wallets, logins, keys).
// Filling by reference and its policy (assessPersonalTierOne above) do not read this.
export const AGENT_HIDE_TYPES = Object.freeze(new Set([...ADDRESS_LIKE_TYPES, PROFILE_TYPE]));
// SELECTFILL01431 (the owner's spec of 5 Dec 2026; the routing seat's ruling 7): a CARD's parts that the person's own
// screens already show in the clear are readable by the agent too: its holder, its expiry (the month and the year, or the
// one-box expiry) and its billing address. "Why: any odd widget can then be handled with the agent's ordinary tools." Its
// number and its security code stay references, never values, and so does anything else saved on it. A card has NO "Hide
// from agent" switch (ruled: AGENT_HIDE_TYPES above is unchanged); a card with a site lock lists nothing, and a part
// stored blind from a page is left out, as an address's is.
export const CARD_READABLE_MEANINGS = Object.freeze(['cardholder', 'expiry month', 'expiry year', CARD_EXPIRY, 'billing address']);
const agentReadType = type => AGENT_HIDE_TYPES.has(type) || type === 'card';
// A value longer than this is no part of an address (the address save keeps the same bound) and is left out.
export const AGENT_VALUE_MAX = 256;
/** Whether a LISTED entry can have readable values at all, from its descriptor row alone. A listing asks this before it
 *  asks the vault for an entry's values (agentReadableValues looks the entry up again and makes every test itself), so
 *  listing a vault of logins costs what it did (measured without it: 91 ms more for 3,000 logins, growing with the square). */
export const mayHoldAgentValues = entry => agentReadType(entry?.type) && entry.hiddenFromAgent !== true && entry.siteLocked !== true;
/** The entry's readable fields as [[meaning, saved label], ...] in the type's own order, or null when none is readable.
 *  An address whose name is saved as a given name and a family name (ruling 5) gives two pairs for 'full name', in that
 *  order: the name is the two said one after the other. If either part was stored blind, the name is left out whole. */
export function agentReadableLabels(entry) {
  const type = entry?.type;
  if (!agentReadType(type) || entry.hiddenFromAgent === true || entry.siteLocked === true) return null;
  // Captured from a page, or stored blind by another route (blindFields): either way the agent never saw the value.
  const captured = new Set([...(Array.isArray(entry.capturedFields) ? entry.capturedFields : []), ...(Array.isArray(entry.blindFields) ? entry.blindFields : [])]);
  const fields = (Array.isArray(entry.fields) ? entry.fields : []).filter(row => typeof row?.label === 'string');
  const pairs = [];
  if (type === PROFILE_TYPE) {
    for (const label of PROFILE_ADDRESS_LABELS) {
      if (!captured.has(label) && fields.some(row => row.label === label)) pairs.push([label, label]);
    }
  } else if (type === 'card') {
    // (SELECTFILL01431: only the parts named above, by the one meaning table; a meaning two labels are tied for is left out.)
    const chosen = personalFieldChoices('card', fields);
    for (const meaning of CARD_READABLE_MEANINGS) {
      if (chosen.has(meaning) && !captured.has(chosen.get(meaning))) pairs.push([meaning, chosen.get(meaning)]);
    }
  } else {
    const chosen = personalFieldChoices(type, fields);
    for (const meaning of PERSONAL_ENTRY_SCHEMAS[type].fields) {
      const labels = meaning === 'full name' ? personalNameLabels(type, fields) : chosen.has(meaning) ? [chosen.get(meaning)] : [];
      if (labels.length && !labels.some(label => captured.has(label))) for (const label of labels) pairs.push([meaning, label]);
    }
  }
  return pairs.length ? pairs : null;
}

// AGENTADDR01431, the routing seat's rulings 1 and 4 (4 Dec 2026, 22:20Z): how a value the broker FILLED from such an entry
// reads in the page afterwards. It follows what the agent may read of the entry, never a field's protected flag:
//   'plain'   the agent may read this value from the Broker (agentReadableLabels above), so the page shows it as it is: a
//             "[typed secret]" over a value the agent already holds would only mislead it;
//   'hidden'  the person hid the entry, or this one field was stored blind (blindFields): the value is one of the reply
//             scrub's secrets (its box masked, the page's words scrubbed of it), so filling by reference and then reading
//             the page does not hand a hidden address, or a value the agent never saw, back;
//   'locked'  the entry has a site lock, so the agent reads none of it from the Broker: the box it was filled into is masked;
//   'place'   (FRICTION23 D9 round 2, the routing seat's ruling R1 of 5 Dec 2026: "The COUNTRY and the STATE/REGION of any
//             address are never reply-scrub secrets, hidden or locked": "United States" and "Nevada" are in every list and
//             article on every site and identify no one.) The state or the country of an address the agent may not
//             read: the box it was filled into is masked (fillMasksBox), and the page's other words are left alone. A
//             caller that asks only "may the agent read it" (anything but 'plain') answers as for 'hidden';
//   null      this rule says nothing of the label, and the caller's own rule decides as it did before: another type, the
//             rest of a profile, the entry's own bookkeeping, and a readable entry's custom, tied or captured field.
// A hidden or locked address, email or phone item is covered whole (its custom fields too: "hide this entire address"); a
// profile only in its home and work address.
const ENTRY_BOOKKEEPING = /^(?:title|username|password|url|notes|kp2a_url.*|apc .*)$/iu;
// FRICTION23 D9 round 2 (the routing seat's ruling R1, 5 Dec 2026 ~21:10Z): "The COUNTRY and the STATE/REGION of any address
// are never reply-scrub secrets, hidden or locked, card billing or an address entry ... Their boxes keep the mark."
// Whether a label of an address, email or phone item, or of a profile, is such a place: an address's state or country by
// the one meaning table (its aliases too: address-level1, country-name); a label the table gives no meaning whose words
// are only a place's ("Province", "Region", "State / Province", "Country/Region", "Country code": the third review's S2;
// "Region manager" is a person, and "County" is neither); a profile's home or work state or country. Asked by the reading
// rule below ('place') and by the owner's note of a typed value (a captured state is no secret either: its S1).
const PLACE_WORDS = /^(?:state|province|region|country)(?: (?:(?:or|and) )?(?:state|province|region|country|code|name))*$/u;
export function addressPlaceLabel(entry, label) {
  const type = entry?.type;
  if (typeof label !== 'string' || !AGENT_HIDE_TYPES.has(type)) return false;
  if (type === PROFILE_TYPE) return PROFILE_ADDRESS_LABELS.includes(label) && / (?:state|country)$/u.test(label);
  const meaning = personalFieldMeaning(type, label);
  if (meaning !== null) return ['state', 'country'].includes(meaning);
  return PLACE_WORDS.test(label.normalize('NFKC').toLowerCase().replace(/[^a-z]+/gu, ' ').trim());
}
export function agentPageReading(entry, label) {
  const type = entry?.type;
  // SELECTFILL01431: of a card, this rule speaks only for a part the agent may read ('plain'). Its number, its code, a
  // captured part and every part of a site-locked card get null: the caller's own rule keeps them secrets, as before.
  if (type === 'card') return typeof label === 'string' && (agentReadableLabels(entry) ?? []).some(([, saved]) => saved === label) ? 'plain' : null;
  if (!AGENT_HIDE_TYPES.has(type) || typeof label !== 'string') return null;
  if (type === PROFILE_TYPE ? !PROFILE_ADDRESS_LABELS.includes(label) : ENTRY_BOOKKEEPING.test(label.trim())) return null;
  // (R1: the state or region and the country, of an address or of a profile's home or work address.)
  const place = addressPlaceLabel(entry, label);
  if (entry.hiddenFromAgent === true) return place ? 'place' : 'hidden';
  // A field stored blind (the vault's blindFields): the agent never saw it, so it reads as a hidden value does wherever it is filled.
  if (Array.isArray(entry.blindFields) && entry.blindFields.includes(label)) return place ? 'place' : 'hidden';
  if (entry.siteLocked === true) return place ? 'place' : 'locked';
  return (agentReadableLabels(entry) ?? []).some(([, saved]) => saved === label) ? 'plain' : null;
}
// FRICTION23 D9 (the routing seat's ruling of 5 Dec 2026 ~17:30Z, "masking more, never less": "mask EVERY box that a fill
// from a site-locked or hidden entry writes into ... whatever the box's name"). Whether the BOX a fill of this label writes
// into is masked in page reads afterwards, whatever the box is named: every label of an entry the person hid or locked to
// its site (an address, an email or a phone item, a profile, a card), a field stored blind, and a card part stored blind
// from a page. A box named as an address's is masked already by the display contract; this covers a box it has no name
// for ("Address", "Town", "Postcode", a dropdown of regions), which showed the typed text in describe. False for what the
// agent may read, for a card without a lock (its number's and its code's boxes are a card's by name, and the reply scrub
// knows the values), and for a login: as before. An entry that cannot be looked up is the caller's to mask (fail closed).
/** Whether fillMasksBox can say yes for an entry of this type at all (a caller asks before it looks the entry up). */
export const fillMayMaskBox = type => agentReadType(type);
export function fillMasksBox(entry, label) {
  if (typeof label !== 'string' || !agentReadType(entry?.type)) return false;
  if (entry.siteLocked === true || entry.hiddenFromAgent === true) return true;
  const reading = agentPageReading(entry, label);
  if (entry.type === 'card' && ['card number', 'security code'].includes(entry.confirmedFields?.[label])) return true;
  if (reading === 'hidden' || reading === 'place') return true;
  // (A card part stored blind: by the same two lists the reading rule itself reads, agentReadableLabels.)
  return entry.type === 'card' && reading !== 'plain' && [entry.capturedFields, entry.blindFields].some(list => Array.isArray(list) && list.includes(label));
}
// FRICTION23 D9, the routing seat's ruling (a) of 5 Dec 2026 18:32Z: "A value the broker fills from a SITE-LOCKED entry
// becomes the reply scrub's secret for the session, as a hidden entry's is, and so does each part it writes of a locked
// card's one-line billing address." (It changes AGENTADDR01431's ruling 4 for 'locked' from "its box is masked" to "as
// hidden".) A mark on the box alone does not keep that promise: a page the browser restores, a reading world the engine
// makes again, a picture and the ariaRegion read all showed the text. For one label of a site-locked entry that a fill
// WRITES (the owner asks at the write, row by row: noteLockedSources), this answers how the scrub holds it, or null where
// this rule says nothing and the owner's own rule decides as before:
//   'value'    the saved value, as a hidden entry's: a site-locked address, email or phone item and a site-locked
//              profile's addresses ('locked' above); the rest of a site-locked profile that is not already its secret
//              tier (a name, a birth date); a field the person added to a site-locked card; and a site-locked card's
//              holder, number or code saved under another name than the one the owner's own rule knows (cc-name,
//              cc-number, cc-csc: the second review's S1);
//   'billing'  a site-locked card's billing address: the ONE part the row writes (round 2, the verify's F1: a ZIP-only fill
//              registers the ZIP alone), or the saved value where a box takes the text whole; never its state or its
//              country (R1). The parts: billingScrubParts, src/pure/billing-address-split.mjs (the owner imports the
//              splitter itself, so this module, which the app's client loads, does not);
//   null       the state or region and the country of any address (R1, 'place' above); a card's holder, number and
//              code under their own names (the scrub's already) and its expiry (a card's
//              boxes by name in every read; "09" and "2031" are too common to hunt for), the entry's own bookkeeping (its
//              title, notes, "APC Type": the second review's F1, the word "card" was masked in every listing), an entry
//              with no site lock, and every other type.
const CARD_SCRUB_OWN = Object.freeze(['cardholder', 'card number', 'security code']);
const CARD_EXPIRY_BOXES = Object.freeze(['expiry month', 'expiry year', CARD_EXPIRY]);
export function lockedFillKind(entry, label) {
  if (typeof label !== 'string' || entry?.siteLocked !== true || !agentReadType(entry.type) || ENTRY_BOOKKEEPING.test(label.trim())) return null;
  if (entry.type === 'card') {
    const meaning = personalFieldMeaning('card', label);
    if (CARD_SCRUB_OWN.includes(label.toLowerCase()) || CARD_EXPIRY_BOXES.includes(meaning)) return null;
    return meaning === 'billing address' ? 'billing' : 'value';
  }
  const reading = agentPageReading(entry, label);
  if (reading === 'place') return null; // (R1: never a scrub secret; its box is marked)
  if (reading === 'locked') return 'value';
  return entry.type === PROFILE_TYPE && PERSONAL_ENTRY_SCHEMAS[PROFILE_TYPE]?.fields.includes(label)
    && !PERSONAL_ENTRY_SCHEMAS[PROFILE_TYPE].secretFields.includes(label) ? 'value' : null;
}
