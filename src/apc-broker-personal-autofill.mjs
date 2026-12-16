import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { routeNext } from './pure/route-order.mjs';
import { siteLockDecision, siteLockPageDestination } from './apc-broker-site-lock.mjs';
// Record selection and custody for blind personal autofill. Only descriptors
// are read before the outbound gate; values never appear in caller receipts.
import { CARD_EXPIRY, NAME_FAMILY, NAME_GIVEN, NAME_MIDDLE, PERSONAL_ENTRY_SCHEMAS, personalFillLabels, personalFieldMeaning, personalOriginOf, personalSelectMeaning } from './apc-broker-personal.mjs';
import { personalFramesOf } from './apc-broker-autofill-frames.mjs';
import { agentPageReading, fillMasksBox, pinnedCardSource } from './apc-broker-personal-policy.mjs';
import { brokerVaultFieldsSource, brokerChoiceRefusal } from './apc-broker-site.mjs';
import { brokerCheckMeaning, isBrokerSafeErrorCode, withBrokerDenial } from './apc-broker-denial.mjs';
import { isBrokerPortCheck } from './apc-broker-browser-port-error.mjs';
import { BILLING_FORMATS, EXPIRY_PATTERNS, billingPartOf, formatPersonalValue, personalRowName } from './apc-broker-autofill-port.mjs';
import { billingCountryOfSplit, splitBillingAddress } from './pure/billing-address-split.mjs';
import { PROFILE_DOCUMENT_IDS, PROFILE_TYPE } from './pure/profile-schema.mjs';

// PROFILES35 (owner's Profiles page, 12 Nov): an email item and a phone item each fill as their own role.
const roles = new Set(['card', 'billing', 'shipping', 'address', 'profile', 'email', 'phone']);
const ADDRESS_LIKE = new Set(['address', 'email', 'phone']);
// PROFILES35: the rows a profile may plan. Names compose first-middle-last, a street its two lines, a birth date one field.
const NAME_PARTS = ['first name', 'middle name', 'last name'];
const STREETS = [['home address line 1', 'home address line 2'], ['work address line 1', 'work address line 2']];
function validProfileRow(row, chosen, documents) {
  if (row.document !== undefined) {
    return Array.isArray(row.fields) && row.fields.length === 0 && row.format === undefined
      && documents.some(doc => doc.document === row.document && doc.name === row.name);
  }
  if (row.name !== undefined || !Array.isArray(row.fields) || row.fields.length < 1 || row.fields.length > 3
    || new Set(row.fields).size !== row.fields.length || row.fields.some(field => !chosen.fields.includes(field))) return false;
  if (row.format === undefined) return row.fields.length === 1;
  if (row.format === 'full-name') return row.fields[0] === 'first name' && row.fields.every((field, index) => index === 0
    || NAME_PARTS.indexOf(field) > NAME_PARTS.indexOf(row.fields[index - 1]));
  if (row.format === 'street-address') return STREETS.some(pair => row.fields[0] === pair[0] && (row.fields.length === 1 || row.fields[1] === pair[1]));
  if (/^bday-(?:iso|mdy|dmy|ymd|day|month|year)$/u.test(row.format)) return row.fields.length === 1 && row.fields[0] === 'date of birth';
  return false;
}
const fail = code => { throw Object.assign(new Error('Choose saved personal records and one exact destination.'), { code }); };
const record = value => value && typeof value === 'object' && !Array.isArray(value);
// SELECTFILL01431 (addendum 2: "every refusal names its reason and a next"): why a personal fill was refused, in fixed
// words by the refusal's own code, and the step that gets the form filled. Never a page value, a label or a selector.
const REFUSAL_WHY = Object.freeze({
  target_not_writable: ['A box the plan pinned could not be written, or did not keep what was written (read-only, hidden, replaced, or a shape it refuses).',
    'Look at the form with describe, then write the parts one box at a time: brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector}}.'],
  target_changed: ['The page changed a pinned box between the plan and the write.', 'Look at the form with describe and call brokerPersonalFill again.'],
  target_ambiguous: ['Two boxes of the form ask for the same part, and the fill does not choose between them.',
    'Narrow the fill to one form or section with within (a selector), or write the part with brokerPrivateFill and an explicit target.'],
  role_ambiguous: ['The form mixes billing and shipping boxes and the fill cannot tell which box is whose.',
    'Narrow the fill to one section with within (a selector), or write each part with brokerPrivateFill and an explicit target.'],
  mapping_missing: ['A required box asks for a part the chosen entry does not hold.', routeNext([{ needs: 'agent', say: 'Where the entry lists its values, type the box yourself with fill.' }, // (ROUTEORDER01015)
    { needs: 'person', say: 'Otherwise the person adds that part to the entry.' }])],
  format_invalid: ['A saved value is not in a shape its box takes (an expiry that is not a month and a year, a date the box cannot hold).',
    routeNext([{ needs: 'agent', say: 'A part the entry lists (values) can be typed with fill.' }, // (ROUTEORDER01015)
      { needs: 'person', say: 'Otherwise the person corrects the saved value.' }])],
  review_changed: ['The page changed while the fill was being reviewed.', 'Look at the form with describe and call brokerPersonalFill again.'],
  scan_bound: ['The form holds more boxes than one fill plans.', 'Narrow the fill to one form or section with within (a selector).'],
  scan_failed: ['The form could not be read.', 'Look at the page with describe; if the form is there, call brokerPersonalFill again.'],
  page_unavailable: ['The page was closed or moved on before the fill.', 'Open the page again and call brokerPersonalFill.'],
  frame_invalid: ['A frame named in frames is not there as named: its selector finds no single visible iframe, its origin is not the frame\'s own, or it changed during the fill.',
    'Read the frames with describe (each with its selector and origin) and name the frame again; the origin is the frame\'s own, not the page\'s.'],
  secret_custom_widget: ['The only box found for the card is a list the page draws itself for its number or security code. Such a value is never chosen from a list (the list would hold it in its own words). Nothing was opened or pressed.',
    'If the page also has an ordinary text box for it, name that box: brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector}}. Otherwise the person enters it by hand.'],
  secret_unmasked: ['A box that would take a secret part is one the page shows in the clear, where a later read would show it.',
    'Write that part with brokerPrivateFill and an explicit target, after the person\'s approval.'],
});
const REFUSAL_OTHER = ['The fill was refused on the way to a box (cause names the check that refused; no value is in it).',
  'Look at the form with describe (it names each frame and box). A box in a frame takes its part by brokerPersonalFill with frames:[{selector, origin}] (each frame by its iframe selector and its own origin), or one part at a time by brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector, frame:{selector, origin}}}; a part the entry lists (values) can be typed with fill.'];
function refusalDetail(error, code) {
  const own = /^apc_broker_autofill_([a-z_]+)$/u.exec(code)?.[1] ?? null;
  const cause = own ?? (isBrokerSafeErrorCode(error?.code) ? error.code.replace(/^apc_broker_browser_port_/u, '') : null);
  const check = isBrokerPortCheck(error?.check) ? error.check : null;
  // SELECTFILL01431 (addendum 2): the card's boxes are in a frame this fill was not pointed at: which frame, and how to point at it.
  if (own === 'card_in_frame') {
    const origins = (Array.isArray(error?.frames) ? error.frames : []).filter(item => { try { return typeof item === 'string' && new URL(item).origin === item; } catch { return false; } }).slice(0, 4);
    const where = origins.length ? `a frame of ${origins.join(', ')}` : 'a frame of the page';
    return { cause: own, ...(origins.length ? { frames: origins } : {}),
      // (STRIPECARD01431: with no frame named the fill looks for the card's frame itself; where it chose none, the reply says
      // what it would have chosen, so the agent knows why it is asked to name one.)
      why: `The card's boxes are not in the page's own document: they are in ${where}, which this fill was not pointed at.${error?.noneNamed === true ? ' No frame was named, and the fill chose none itself: it takes only a frame a person could plainly see and type into (on screen, not covered, not transparent or hidden, at least 100 by 12 pixels, inside `within` where one is given), and only where every frame holding card boxes is of one origin.' : ''} Nothing was typed.`,
      next: `Name the frame: brokerPersonalFill {origin, records, frames:[{selector, origin}]}, where selector finds the iframe in the page (by its title, name or id) and origin is the frame's own${origins.length === 1 ? ` (${origins[0]})` : ''}. With Site binding on, a frame of another origin takes each part by brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector, frame:{selector, origin}}} (field "expiry" types a month and a year saved apart as one).` };
  }
  // (STRIPECARD01431 round 3: the only boxes for this fill were an email or a phone box in a frame that holds a card's boxes.)
  if (own === 'mapping_missing' && Array.isArray(error?.leftContact) && error.leftContact.some(row => ['email', 'phone'].includes(row?.part))) {
    const parts = [...new Set(error.leftContact.map(row => row?.part).filter(part => ['email', 'phone'].includes(part)))].sort();
    return { cause: own, leftEmpty: parts.map(part => ({ part, why: LEFT_CONTACT_WHY })),
      why: `Nothing was typed: the only box for this is ${parts.join(' and ')} in a frame that holds a card's boxes, and a personal fill does not type an email or a phone there (on a processor's card element such a box is usually the processor's own sign-up, and an email typed into it can start that sign-in).`,
      next: 'If the payment asks for it, type it yourself: fill {label, value} (describe lists the box among that frame\'s fields, by its label).' };
  }
  const [why, next] = (own !== null && Object.hasOwn(REFUSAL_WHY, own) ? REFUSAL_WHY[own] : null) ?? (code === 'broker_personal_autofill_refused' ? REFUSAL_OTHER : [null, null]);
  return { ...(cause && cause !== code ? { cause } : {}), ...(check ? { check, checkMeaning: brokerCheckMeaning(check) } : {}), ...(why ? { why, next } : {}) };
}
const withCompleted = (result, completed) => {
  if (!completed || result?.ok === true) return result;
  const writtenFields = [...new Set([...(completed.fields ?? []), ...(result?.writtenFields ?? [])])];
  // (STRIPECARD01431 round 3: the contact boxes the completed fill left empty are still said beside what it wrote.)
  const leftEmpty = [...(Array.isArray(result?.leftEmpty) ? result.leftEmpty : []), ...(Array.isArray(completed.leftEmpty) ? completed.leftEmpty : [])]
    .filter((row, index, all) => all.findIndex(other => other?.part === row?.part) === index);
  return { ...result, partial: true, writtenFields, writtenFieldCount: writtenFields.length, ...(leftEmpty.length ? { leftEmpty } : {}) };
};

// EDGEFRAMES F8b (the routing seat, 2 Dec 2026; the owner's truth rule): a personal fill that leaves some of a card's parts
// unwritten never answers a plain ok/filled. It names each part not written and why, and its next names the route that
// writes them. F8c: no route changes here; only what the reply says. A part counts only when the card holds it and the
// fill either planned it and stopped, or its box sits in one of the page's frames.
const CARD_PARTS = Object.freeze({ 'card number': 'card number', 'expiry month': 'expiry', 'expiry year': 'expiry', [CARD_EXPIRY]: 'expiry',
  'security code': 'security code' });
function cardTruth(result, { records, plan, framedCard, origin, unplaced = [], clean }) {
  const card = records.find(row => row.type === 'card');
  // Only a fill that ran: a pending approval receipt, a refusal or an exposure-unknown answer passes as it is.
  if (card && result?.ok === false && result.secretExposed === null) {
    return { ...result, next: 'Inspect the current form with describe before taking another action. The fill could not verify the state of every box.' };
  }
  if (!card || !result || result.secretExposed === null || (result.ok !== true && result.code !== 'broker_personal_autofill_partial')) return result;
  const cardPartOf = field => CARD_PARTS[personalFieldMeaning('card', field, card.confirmedFields)] ?? null;
  const held = new Set(card.fields.map(cardPartOf).filter(Boolean));
  const planned = new Set(plan.filter(row => row.role === 'card').flatMap(row => row.fields.map(cardPartOf)).filter(Boolean));
  const listed = result.ok === true ? result.fields : result.writtenFields;
  const written = new Set((Array.isArray(listed) ? listed : []).filter(item => typeof item === 'string' && item.startsWith('card:'))
    .flatMap(item => item.slice(5).split('+').map(cardPartOf)).filter(Boolean));
  const notWritten = [];
  for (const part of ['card number', 'expiry', 'security code']) {
    // SELECTFILL01431 (ruling 5): a part the plan found no box for, where the planner saw why (rulings 1 and 5).
    const lost = unplaced.find(row => row.part === part) ?? null;
    // (Fix round 2, B2: an expiry of two boxes, one of them a list the page draws and left alone, is not "written" by the other.)
    if (!held.has(part) || (written.has(part) && lost?.why !== 'custom_list')) continue;
    const frame = framedCard.find(row => !row.named && row.parts.includes(part)) ?? null;
    // (Fix round 2, B2: an expiry the agent may not read, a card with a site lock or a part stored blind; asked first, so
    // a written year beside a month left out of the page's own list is not said as a fill that stopped.)
    if (lost?.why === 'custom_list' && part === 'expiry') notWritten.push({ part,
      why: 'its box is a list the page draws itself, and a part of this card that the agent may not read is never chosen from a list (the page would show it)', lost: 'custom_list' });
    else if (planned.has(part)) notWritten.push({ part, why: 'the fill stopped before it was written' });
    else if (frame) notWritten.push({ part, why: `its box is in a frame of ${frame.origin}, which this fill did not write`, frame: frame.origin });
    else if (lost?.why === 'custom_list') notWritten.push({ part, why: 'its box is a list the page draws itself, and a card number or security code is never chosen from a list', lost: 'custom_list' });
    else if (lost?.why === 'unnamed') notWritten.push({ part, why: `no box of this form is named as its box (${lost.boxes} empty ${lost.boxes === 1 ? 'box sits' : 'boxes sit'} beside the card's with no name the fill reads)`, lost: 'unnamed' });
    // FRICTION23 (the routing seat's ruling 4b): a form that asks whose card it is and shows no box for its number.
    else if (lost?.why === 'no_box') notWritten.push({ part, why: 'this form has no box the fill reads as the card number\'s', lost: 'no_box' });
  }
  // (Fix round 2, B2: the holder of a card the agent may not read, left out of a list the page draws.)
  if (unplaced.some(row => row.part === 'cardholder' && row.why === 'custom_list')) notWritten.push({ part: 'cardholder',
    why: 'its box is a list the page draws itself, and a part of this card that the agent may not read is never chosen from a list (the page would show it)', lost: 'custom_list' });
  if (!notWritten.length) return clean === false
    ? { ...result, next: 'Inspect the current form with describe before taking another action.' } : result;
  // CARDFIX1212 (the Advisor's ruling of 12 Dec, point 1): the agent's recovery, offered only for a part this fill verified
  // unwritten. A part the plan never placed (no box named for it, a box the page draws itself, a box in a frame this fill
  // did not write) was never written. A part the fill stopped before is offered only when the stop was clean (every box it
  // did write read back as written); an unclean stop offers nothing: the agent looks at the page first, never replays blind.
  // Each entry names the saved field (never its value) and, where the page reading saw them, the boxes it could not name,
  // by selector and by what each says of itself. The individual private fill writes one, and checks the box and the person's
  // approval again before it does; the broker stays the only writer.
  const recovery = [];
  for (const row of clean === false ? [] : notWritten) {
    if (row.part === 'cardholder') continue;
    if (row.why === 'the fill stopped before it was written' && clean !== true) continue;
    const framed = row.frame ? framedCard.filter(frame => frame.origin === row.frame && !frame.named)
      .flatMap(frame => (frame.candidates ?? []).filter(box => box.part === row.part)) : [];
    const candidates = unplaced.find(item => item.part === row.part)?.candidates ?? framed;
    const fieldsWritten = (listed ?? []).filter(name => name.startsWith('card:')).flatMap(name => name.slice(5).split('+'));
    for (const field of card.fields.filter(label => cardPartOf(label) === row.part && !fieldsWritten.includes(label))) {
      const target = { origin, selector: '<selected box selector>' };
      if (row.frame || candidates.some(box => box.frame)) {
        target.frame = { origin: row.frame ?? candidates.find(box => box.frame).frame.origin, selector: '<selected iframe selector>' };
      }
      recovery.push({ part: row.part, field, by: 'brokerPrivateFill',
        command: { op: 'brokerPrivateFill', transferSession: '<from brokerTransferOpen>', entryId: card.entryId, field, target },
        ...(row.frame ? { frame: row.frame } : {}), ...(candidates.length ? { candidates } : {}) });
    }
  }
  const framed = notWritten.filter(row => row.frame);
  const foreign = framed.filter(row => row.frame !== origin);
  const code = notWritten.some(row => row.part === 'security code' && !row.lost);
  const steps = [];
  const unnamed = notWritten.filter(row => row.lost === 'unnamed'), drawn = notWritten.filter(row => row.lost === 'custom_list');
  if (unnamed.length) steps.push(`for the ${unnamed.map(row => row.part).join(' and the ')}, find the box with describe and name it: brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector}} (the expiry is in the entry's values and can be chosen with fill); where the form does not ask for it, nothing more is needed`);
  if (notWritten.some(row => row.lost === 'no_box')) steps.push('for the card number, where the form asks for it, find its box with describe and name it: brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field:\'card number\', target:{origin, selector}}; where the form does not ask for it (a card the site already holds), nothing more is needed');
  if (drawn.length) steps.push(`for the ${drawn.map(row => row.part).join(' and the ')}, name an ordinary text box if the page has one (brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector}}); otherwise the person enters it by hand`);
  if (framed.length && foreign.length < framed.length) steps.push(`name the frames in frames (each its iframe selector and origin, as describe shows them): brokerPersonalFill {origin, records, frames:[{selector, origin}]}`);
  if (foreign.length) steps.push(`a frame of another site than the page (${[...new Set(foreign.map(row => row.frame))].join(', ')}) takes each part by brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector, frame:{selector, origin}}}, after the person's approval`);
  if (code) steps.push(`the security code goes by brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field:'security code', target:{origin, selector, frame:{selector, origin}}}`);
  if (recovery.some(row => row.candidates?.length)) steps.push('the reply\'s recovery lists, for a part with no box the reading could name, the empty boxes beside the card\'s (by selector, with what each says of itself): propose the right one with brokerTransferOpen, then brokerPrivateFill {transferSession, entryId, field, target:{origin, selector}}; APC checks that box and your payment approval again before it writes, and refuses a box that asks for another thing');
  const writtenFields = Array.isArray(listed) ? listed : [];
  return { ok: false, code: 'broker_personal_autofill_partial', partial: true, writtenFields, writtenFieldCount: writtenFields.length,
    ...(result.records ? { records: result.records } : {}),
    // (CARDSELECT0812 row 8: a part left out of a list the page draws says so in its one word, custom_list.)
    notWritten: notWritten.map(({ part, why, lost }) => ({ part, why, ...(lost === 'custom_list' ? { lost } : {}) })),
    ...(recovery.length ? { recovery } : {}),
    next: clean === false ? 'Inspect the current form with describe before taking another action. The state of the remaining boxes is uncertain.' : `Not written: ${notWritten.map(row => `the ${row.part} (${row.why})`).join('; ')}. To write them: ${steps.join('; ')}.`,
    secretExposed: false, retrySafe: false, submitted: false, reason: 'broker_personal_autofill_partial' };
}

// SELECTFILL01431 (F2, with ruling 5: never ok while a planned part is blank): a first-name or last-name box that took
// nothing from the address's one saved full name (a one-word name has no last name) is named in the reply, with a next.
const NAME_BOX = Object.freeze({ 'given-name': 'first name', 'family-name': 'last name' });
// SELECTFILL01431 (the attack's F3): the saved country label of the record a state row is of, for a row that goes into a
// dropdown (a native select or a custom list) of a plan that has no country row of the same record; else null.
function stateCountryField(row, plan, records) {
  if (!['select', 'combobox'].includes(row?.inputType) || !Array.isArray(row.fields) || row.fields.length !== 1 || row.format !== undefined
    || personalSelectMeaning(row.fields[0]) !== 'state') return null;
  const chosen = records.find(item => item.role === row.role && item.entryId === row.entryId);
  if (!chosen || chosen.type !== 'address') return null;
  if (plan.some(other => other !== row && other.role === row.role && other.entryId === row.entryId && Array.isArray(other.fields) && other.fields.length === 1
    && personalSelectMeaning(other.fields[0]) === 'country')) return null;
  return chosen.fields.find(field => !row.fields.includes(field) && personalSelectMeaning(field) === 'country') ?? null;
}

// (The attack's F6, F11, F12 and F16: also a name box the planner could not place (`left`: no saved name for it, two
// boxes or two addresses the page does not tell apart, a name the agent may not read into a box the page shows), and a
// full name that does not split plainly. Said on a not-stuck answer too. A name box never refuses a fill.)
const NAME_LEFT_WHY = Object.freeze({
  no_source: 'this address saves no name for it',
  ambiguous: 'the page does not say which address, or which of two such boxes, it belongs to',
  not_readable: 'the page would show it, and this address is hidden from the agent',
});
function namePartTruth(result, emptyParts, writtenFields, left = []) {
  const empty = [...new Set((Array.isArray(emptyParts) ? emptyParts : []).map(format => NAME_BOX[format]).filter(Boolean))];
  // (A one-word name always gives the first name: an empty first name is a name that does not split.)
  const added = empty.map(part => ({ part, why: empty.includes('first name')
    ? 'the saved full name does not split plainly into a first and a last name (a comma, a title, a suffix, or a family name written first), so this box was left as it is'
    : 'the saved full name is one word, so this box was left as it is' }));
  for (const row of Array.isArray(left) ? left : []) {
    if (typeof row?.part === 'string' && Object.hasOwn(NAME_LEFT_WHY, row.why) && !added.some(item => item.part === row.part)) added.push({ part: row.part, why: `${NAME_LEFT_WHY[row.why]}, so this box was left as it is` });
  }
  if (!added.length || !result || result.secretExposed === null || (result.ok !== true && !['broker_personal_autofill_partial', 'not_stuck', 'not_kept'].includes(result.code))) return result;
  const said = `Not written: ${added.map(row => `the ${row.part} (${row.why})`).join('; ')}. If the form requires it, type it with fill when the task gives it; otherwise leave the box.`;
  if (result.ok !== true) return { ...result, notWritten: [...(result.notWritten ?? []), ...added], next: `${result.next ?? ''}${result.next ? ' ' : ''}${said}` };
  return { ok: false, code: 'broker_personal_autofill_partial', partial: true, writtenFields, writtenFieldCount: writtenFields.length,
    ...(result.records ? { records: result.records } : {}), notWritten: added, next: said,
    secretExposed: false, retrySafe: false, submitted: false, reason: 'broker_personal_autofill_partial' };
}

// FRICTION23 (the owner's mail report of 4 Dec 2026, item 2): what a fill says of the card's one-field billing address.
// A text that does not split plainly leaves every billing box as it is, and the reply names "billing address" with the
// route that does write it (the agent may read the text: values, then fill). A text that splits but has no country or no
// second line leaves that box; the reply says so only where the form requires the box. A part two boxes ask for, or one
// that a list the page draws would show against the card's reading rule, is named too. Never ok over a part not written.
const BILLING_LEFT_WHY = Object.freeze({
  ambiguous: 'two boxes of this form ask for it and the page does not say which is the card\'s',
  custom_list: 'its box is a list the page draws itself, and a billing address the agent may not read is never chosen from a list (the page would show it)',
  // (STRIPECARD01431 follow-up 1: the card's own boxes went into a processor's frame, whose postal-code box stands empty.)
  no_billing_address: 'this card has no billing address saved, and the card form\'s postal-code box is empty',
  // (CARDBILLING0912, rule d: the card's own form holds address boxes the fill did not take for the card's.)
  not_billing_set: 'the card form\'s address boxes were left as they are: a fill of the card alone takes them only where that form holds one address set (one street box, one postal-code box), all of it empty, with no shipping or delivery words, and no address is named beside the card',
});
// STRIPECARD01431 round 2 (the review's M1 and M2): a frame that holds a card's boxes may also hold an email or a mobile
// box. An address's own email and phone are never typed there (on a processor's card element such a box is the
// processor's own sign-up; typing an email into Stripe's starts Link's sign-in). The answer says which were left, so
// that an ok does not read as "every required box is filled".
const LEFT_CONTACT_WHY = 'left empty: a personal fill does not type an email or a phone into a frame that holds a card\'s boxes, from an address or from a record of its own (on a processor\'s card element such a box is usually the processor\'s own optional sign-up); if the payment asks for it, type it with fill';
const leftContactOf = pinned => (Array.isArray(pinned?.leftContact) ? pinned.leftContact : []).filter(row => ['email', 'phone'].includes(row?.part)).slice(0, 4).map(row => ({ part: row.part, why: LEFT_CONTACT_WHY }));
function billingTruth(result, { emptyParts, unsplit, required = [], left = [], writtenFields, readable = true }) {
  const added = [];
  const empty = (Array.isArray(emptyParts) ? emptyParts : []).filter(format => BILLING_FORMATS.includes(format));
  if (unsplit && empty.length) added.push({ part: 'billing address',
    why: 'the card\'s saved billing address is one text that does not split plainly into a street, city, state and postal code (United States and Canada shapes are read), so its boxes were left as they are' });
  else for (const format of empty) {
    const part = billingPartOf({ format });
    if (required.includes(format) && !added.some(row => row.part === `billing ${part}`)) added.push({ part: `billing ${part}`, why: `the card's saved billing address has no ${part}, and the form requires this box` });
  }
  for (const row of Array.isArray(left) ? left : []) {
    if (typeof row?.part === 'string' && Object.hasOwn(BILLING_LEFT_WHY, row.why) && !added.some(item => item.part === `billing ${row.part}`)) added.push({ part: `billing ${row.part}`, why: BILLING_LEFT_WHY[row.why] });
  }
  if (!added.length || !result || result.secretExposed === null || (result.ok !== true && !['broker_personal_autofill_partial', 'not_stuck', 'not_kept'].includes(result.code))) return result;
  // (The non-author review's N3: a card whose billing address the agent may not read lists no such value; its next says so.)
  // (A card with no billing address at all: there is nothing to read. Two things write the box; a payment form usually
  // refuses to pay while it is empty.)
  const bare = (Array.isArray(left) ? left : []).some(row => row?.why === 'no_billing_address') && added.every(row => row.why === BILLING_LEFT_WHY.no_billing_address);
  // (Round 2, the non-author verify's M1: the address route is named ONLY where the planner marked that an address fill
  // would take that box (addressRoute), with the box's own frame and what that frame's form requires of an address;
  // anywhere else, an element nobody has seen included, the reply names the Broker-app route alone.)
  const zipNote = (Array.isArray(left) ? left : []).find(row => row?.why === 'no_billing_address' && row.addressRoute === true && typeof row.frame?.selector === 'string' && row.frame.selector.length > 0
    && row.frame.selector.length <= 4096 && typeof row.frame.origin === 'string' && row.frame.origin.length <= 512) ?? null;
  const zipAsks = zipNote ? [...new Set((Array.isArray(zipNote.asks) ? zipNote.asks : []).filter(part => typeof part === 'string' && /^[a-z0-9 ]{1,40}$/u.test(part)))].slice(0, 12) : [];
  const zipRoute = zipNote
    ? ` Or name a saved address for that frame alone: brokerPersonalFill {origin, records:{address:<address entry id>}, frames:[${JSON.stringify({ selector: zipNote.frame.selector, origin: zipNote.frame.origin })}], within:${JSON.stringify(zipNote.frame.selector)}}; \`within\` keeps the address out of the page's own boxes. Use a saved address that holds a postal code.${zipAsks.length ? ` That frame's form requires of an address: ${zipAsks.join(', ')}; a saved address that lacks one of those may be refused whole.` : ''}`
    : '';
  // (CARDBILLING0912: where the boxes were left because the page did not mark them, the one fill that places the card's
  // billing address, by the engine, nothing read: the same card named as `billing` too.)
  const cardId = typeof result?.records?.card === 'string' && result.records.card.length <= 128 ? JSON.stringify(result.records.card) : '<this card\'s id>';
  const setRoute = added.some(row => row.why === BILLING_LEFT_WHY.not_billing_set)
    ? `If those boxes are the card's billing address, one fill places it without reading it, the same card named as billing too: brokerPersonalFill {origin, records:{card:${cardId}, billing:${cardId}}} (it writes every unmarked address box of the page, so not where they hold another address). `
    : '';
  const said = `Not written: ${added.map(row => `the ${row.part} (${row.why})`).join('; ')}. ${setRoute}${bare
    ? `The payment form may refuse to pay until that box is filled. To write it: type the postal code into that box yourself: fill {label, value}, with this fill's identityId if it had one (describe lists the box among the card frame's fields, by its label; if its reply says frames were cut, the box may be in a frame it did not read). Or your user adds a billing address to the card in the Broker app and this fill is repeated (an agent adds one only to a card an agent created: brokerAddField {entryId, label:"billing address", value}).${zipRoute}`
    : readable
      ? 'To write it: read the card\'s billing address in the card\'s values (brokerFind and brokerByTitle give them) and type each part into its box with fill.'
      : 'This card\'s billing address is not one the agent may read (the card is locked to its site, or hidden), so these boxes are for your user to type.'}`;
  if (result.ok !== true) return { ...result, notWritten: [...(result.notWritten ?? []), ...added], next: `${result.next ?? ''}${result.next ? ' ' : ''}${said}` };
  return { ok: false, code: 'broker_personal_autofill_partial', partial: true, writtenFields, writtenFieldCount: writtenFields.length,
    ...(result.records ? { records: result.records } : {}), notWritten: added, next: said,
    secretExposed: false, retrySafe: false, submitted: false, reason: 'broker_personal_autofill_partial' };
}

// STRIPECARD01431 (5 Dec 2026; measured on Stripe's real card element, which the owner's payment waited on for two days).
// A page may ADD a box in answer to the fill's own typing: Stripe's card frame has no ZIP box until the number is in, and
// adds one within 400 ms. The frame is then no longer the document that was planned and reviewed, so the engine's own
// typing stopped after the number, and a ZIP box that appeared later was never written. One brokerPersonalFill therefore
// goes on in a further PASS for the card's parts that are not written yet: a whole new run of its own, started only
// AFTER the earlier pass's own gate has finished (its approvals recorded, its released values dropped), in which the
// boxes are found again, reviewed again and pass the same gate again; nothing of an earlier pass's approval is reused.
//   - after a pass that stopped BETWEEN two boxes because the page changed under it (every box it wrote read back as
//     written), on any page: the parts it planned and did not reach;
//   - after a pass that finished, where the card went into a frame (a processor's element): a box that was not there
//     when that pass was planned.
// A further pass that finds no box left to plan changes nothing: the fill's answer is the earlier pass's. One that is
// refused for any other reason is the fill's answer, as a partial that still names what was written. At most CARD_PASSES
// passes, and each must have written one of the card's boxes.
const CARD_PASSES = 4;
// A box a processor's element adds in answer to the number may not be there yet when the further pass looks: Stripe's ZIP
// box comes up to 400 ms after the number (measured), and a fill of three boxes can be done sooner than that. Where the
// card went into a frame and no postal code is written yet, a pass that found no box left to plan looks again after each
// of these waits (1.2 s in all, then the fill answers): to write the ZIP of a card that has one, and to SAY the box is
// empty for a card that has no billing address. Every other fill waits nothing.
const LATE_BOX_WAITS_MS = Object.freeze([250, 350, 600]);
const NOTHING_MORE = Object.freeze({ nothingMore: true });
export function createPersonalAutofill({ getVault, pin, prepare, beforeWrite = () => {}, lateBoxWaits = LATE_BOX_WAITS_MS }) {
  // (FRICTION23: `inner.addressRoles`, the address roles the same command fills in its own run, so the card's run leaves
  // their boxes. Never a field of the command.)
  const run = async (command, completed = null, afterFill = null, inner = {}) => {
    let target;
    let plannedPass = false; // (a continuation pass that fails before it has a plan found nothing more)
    try {
      const origin = personalOriginOf(command.origin);
      if (origin !== command.origin || command.frame !== undefined || command.frameName !== undefined
        || (command.within !== undefined && (typeof command.within !== 'string' || !command.within.length || command.within.length > 4096))
        || (command.identityId !== undefined && (typeof command.identityId !== 'string' || !command.identityId.length || command.identityId.length > 128))) {
        fail('broker_personal_autofill_invalid');
      }
      if (!record(command.records)) fail('broker_personal_selection_required');
      let selected = Object.entries(command.records);
      const extra = ['profile', 'email', 'phone'].filter(role => command.records[role] !== undefined).length;
      if (!selected.length || selected.length > 3 + extra || selected.some(([role, id]) => !roles.has(role)
        || typeof id !== 'string' || !id.length || id.length > 512)
        || (command.records.address !== undefined && (command.records.billing !== undefined || command.records.shipping !== undefined))) {
        fail('broker_personal_selection_invalid');
      }
      const frames = personalFramesOf(command.frames);
      const vault = getVault();
      if (!vault?.isOpen) fail('broker_locked');
      const entries = vault.list().entries;
      // PROFILES35: documents to attach from the chosen profile, by slot id.
      if (command.documents !== undefined && (command.records.profile === undefined || !Array.isArray(command.documents)
        || command.documents.length < 1 || command.documents.length > PROFILE_DOCUMENT_IDS.length
        || command.documents.some(id => !PROFILE_DOCUMENT_IDS.includes(id)) || new Set(command.documents).size !== command.documents.length)) {
        fail('broker_personal_selection_invalid');
      }
      // The account lane carries values as text across its process boundary; a document stays on the warm page.
      if (command.documents !== undefined && command.identityId !== undefined) fail('broker_profile_documents_account_unsupported');
      let documents = [];
      // FRICTION23 (rule c, the routing seat's ruling i): `billing` naming the SAME card as `card` says the form's
      // unmarked address boxes are that card's billing address. (`billing` naming a card any other way is a wrong type,
      // as before.)
      const billingAll = typeof command.records.card === 'string' && command.records.billing === command.records.card
        && entries.find(item => item.id === command.records.card)?.type === 'card';
      if (billingAll) selected = selected.filter(([role]) => role !== 'billing');
      // (STRIPECARD01431: what the earlier passes of this fill wrote of the card: its own labels, and the parts of its
      // billing address. Built from the earlier passes' own plan rows, never from an agent's command.)
      const cardDoneLabels = new Set(Array.isArray(inner.cardDoneLabels) ? inner.cardDoneLabels.filter(label => typeof label === 'string') : []);
      const billingDone = [...new Set(Array.isArray(inner.billingDoneParts) ? inner.billingDoneParts.filter(part => typeof part === 'string') : [])];
      const records = selected.map(([role, entryId]) => {
        const entry = entries.find(item => item.id === entryId);
        const type = role === 'card' ? 'card' : role === 'profile' ? PROFILE_TYPE : role === 'email' || role === 'phone' ? role : 'address';
        if (!entry || entry.type !== type) fail('broker_personal_selection_invalid');
        // A profile's empty rows are not targets (answered from length alone, never decrypted).
        // CARDALIAS: a card or an address offers one saved label per declared meaning (its own name or the app's
        // earlier autofill name), stored protected or plain; a profile keeps its protected, exact rows.
        const fields = type === PROFILE_TYPE ? entry.fields.filter(field => field.protected === true
          && PERSONAL_ENTRY_SCHEMAS[type].fields.includes(field.label)
          && vault.fieldIsEmpty?.(entry.id, field.label) === false).map(field => field.label)
          : personalFillLabels(type, entry.fields, entry.confirmedFields); // AGENTADDR01431 (ruling 5): as before, less a name's unused parts
        if (type === PROFILE_TYPE) {
          documents = (command.documents ?? []).map(id => {
            const held = (entry.documents ?? []).filter(doc => doc.id === id);
            if (held.length !== 1) fail('broker_profile_document_missing');
            return { document: id, name: held[0].name, mimeType: held[0].type };
          });
        }
        if (!fields.length && !(type === PROFILE_TYPE && documents.length)) fail('broker_personal_fields_missing');
        // SELECTFILL01431: which of a card's labels the agent may read (its holder and expiry), for the planner: a dropdown
        // it knows only by its options takes a readable part, never another.
        // (An address's too: a first-name or last-name box, which no display contract covers, takes only a part the agent may read.)
        const plain = type === 'card' || type === 'address' ? fields.filter(field => agentPageReading(entry, field) === 'plain') : [];
        return { role, entryId, type, fields, ...(entry.confirmedFields ? { confirmedFields: entry.confirmedFields } : {}), ...(plain.length ? { plain } : {}), ...(billingAll && role === 'card' ? { billingAll: true } : {}), revision: JSON.stringify(entry) };
      });
      const validateRecords = () => {
        if (getVault() !== vault || !vault.isOpen) fail('broker_locked');
        const current = vault.list().entries;
        if (records.some(row => JSON.stringify(current.find(entry => entry.id === row.entryId)) !== row.revision)) {
          fail('broker_entry_changed');
        }
      };
      // FRICTION-PLAN §2(b): addresses finish independently of the card gate.
      // Continue from the actual gated write, including when address approval
      // finishes after this call has returned a pending transfer receipt.
      if (records.some(row => ADDRESS_LIKE.has(row.type)) && records.some(row => row.type === 'card')) {
        const addressRecords = Object.fromEntries(selected.filter(([role]) => role !== 'card'));
        const cardCommand = { ...command, frames, records: { card: command.records.card, ...(billingAll ? { billing: command.records.card } : {}) } };
        delete cardCommand.documents;
        if (!frames.length) delete cardCommand.frames;
        const addressRoles = Object.keys(addressRecords).filter(role => ['billing', 'shipping', 'address'].includes(role));
        const first = await run({ ...command, records: addressRecords }, null, async addressResult => {
          try { validateRecords(); }
          catch (error) {
            return withCompleted({ ok: false, code: error.code, secretExposed: false, submitted: false }, addressResult);
          }
          return withCompleted(await run(cardCommand, addressResult, null, { addressRoles }), addressResult);
        });
        // (STRIPECARD01431 round 3, its review's M2. The records beside the card had no box but an email or a phone box
        // of a frame that holds a card's boxes: nothing was typed for them, by the rule, and nothing of the card was
        // tried. The card is still filled; its answer says which boxes were left.)
        if (first?.ok === false && first.code === 'apc_broker_autofill_mapping_missing' && Array.isArray(first.leftEmpty) && first.leftEmpty.length && first.partial !== true) {
          // (No address role is passed on: the records beside the card typed nothing, so a billing box is the card's
          // own billing address's, as in a fill of the card alone. What was left goes in, for every answer of that fill.)
          const card = await run(cardCommand, null, null, { leftBefore: first.leftEmpty });
          if (!card || typeof card !== 'object') return card;
          const leftEmpty = [...(Array.isArray(card.leftEmpty) ? card.leftEmpty : []), ...first.leftEmpty].filter((row, index, all) => all.findIndex(other => other.part === row.part) === index);
          return { ...card, leftEmpty };
        }
        return first;
      }
      target = await pin({ origin, within: command.within, identityId: command.identityId,
        records: records.map(({ revision, ...row }) => row), ...(frames.length ? { frames } : {}),
        ...(Array.isArray(inner.addressRoles) && inner.addressRoles.length ? { addressRoles: inner.addressRoles } : {}),
        // (STRIPECARD01431: a further pass: the card's labels and billing parts the earlier passes wrote; their boxes are left.)
        ...(cardDoneLabels.size ? { cardDone: [...cardDoneLabels] } : {}), ...(billingDone.length ? { billingDone } : {}),
        ...(documents.length ? { documents: documents.map(({ document, name }) => ({ document, name })) } : {}) });
      validateRecords();
      const plan = target.plan;
      if (!Array.isArray(plan) || !plan.length || plan.length > 32) fail('broker_personal_plan_invalid');
      plannedPass = true;
      for (const row of plan) {
        const chosen = records.find(item => item.role === row.role && item.entryId === row.entryId);
        if (row?.role === 'profile') {
          if (!chosen || chosen.type !== PROFILE_TYPE || !validProfileRow(row, chosen, documents)) fail('broker_personal_plan_invalid');
          continue;
        }
        // CARDALIAS: composed rows are judged by their fields' meanings, so the app's earlier names compose as its new ones.
        const meanings = Array.isArray(row?.fields) ? JSON.stringify(row.fields.map(field => personalFieldMeaning(chosen?.type, field, chosen?.confirmedFields))) : '';
        if (!chosen || !Array.isArray(row.fields) || row.fields.length < 1 || row.fields.length > (row.format === 'full-name' ? 3 : 2)
          || row.fields.some(field => !chosen.fields.includes(field))
          || new Set(row.fields).size !== row.fields.length
          || (row.pattern !== undefined && !(EXPIRY_PATTERNS[row.format] ?? []).includes(row.pattern))
          || (row.format === undefined ? row.fields.length !== 1
            : row.format === 'cc-exp' ? chosen.type !== 'card'
              || ![JSON.stringify(['expiry month', 'expiry year']), JSON.stringify([CARD_EXPIRY])].includes(meanings)
            : row.format === 'cc-exp-month' || row.format === 'cc-exp-year' ? chosen.type !== 'card'
              || meanings !== JSON.stringify([CARD_EXPIRY]) || row.pattern === undefined
            : row.format === 'street-address' ? chosen.type !== 'address'
              || ![JSON.stringify(['address line 1']), JSON.stringify(['address line 1', 'address line 2'])].includes(meanings)
            // AGENTADDR01431 (ruling 5): an address's given name then its family name, as one full name.
            // (SELECTFILL01431: with the additional name between them where the address holds one.)
            : row.format === 'full-name' ? chosen.type !== 'address' || ![[NAME_GIVEN, NAME_FAMILY], [NAME_GIVEN, NAME_MIDDLE, NAME_FAMILY],
              [NAME_GIVEN, NAME_MIDDLE], [NAME_MIDDLE, NAME_FAMILY]].some(parts => meanings === JSON.stringify(parts))
            // SELECTFILL01431 (F2): a first-name or a last-name box, from an address's one saved full name.
            : row.format === 'given-name' || row.format === 'family-name' ? chosen.type !== 'address' || meanings !== JSON.stringify(['full name'])
            // FRICTION23: one part of a card's one-field billing address.
            : BILLING_FORMATS.includes(row.format) ? chosen.type !== 'card' || meanings !== JSON.stringify(['billing address']) || row.pattern !== undefined
            : true)) {
          fail('broker_personal_plan_invalid');
        }
      }
      await target.validate();
      const fields = plan.map(row => row.document ? `profile:document:${row.document}` : personalRowName(row));
      // One source corresponds to one writable target, including composed
      // expiry/street rows. Retain every component's provenance in that source.
      const sources = plan.map(row => {
        const entry = entries.find(candidate => candidate.id === row.entryId);
        return { ...pinnedCardSource(brokerVaultFieldsSource(entry, row.document ? [row.name] : row.fields, origin)),
          ...(row.document ? { document: row.document } : {}),
          // (FRICTION23 D9 round 2, F1: the ONE part of the card's billing address this row writes, by name, for the owner's
          // registration at the write: a ZIP-only fill makes the ZIP a scrub secret, never the city no box took.)
          ...(billingPartOf(row) ? { billingPart: billingPartOf(row) } : {}) };
      });
      const pinned = target;
      // (Round 2: the contact boxes of a card frame left empty. Round 3: what the EARLIER passes of this fill left (completed)
      // and what this pass's plan left, carried to every later pass: whichever pass answers says them.)
      const leftEmptyHere = [...(Array.isArray(completed?.leftEmpty) ? completed.leftEmpty : []), ...(Array.isArray(inner.leftBefore) ? inner.leftBefore : []), ...leftContactOf(pinned)].filter((row, index, all) => all.findIndex(other => other.part === row.part) === index);
      const leftCarried = leftEmptyHere.length ? { leftEmpty: leftEmptyHere } : {};
      // (Put on LAST: the billing truth rebuilds an answer it turns into a partial, and what it rebuilds has no such key.)
      const withLeft = reply => (leftEmptyHere.length && reply && typeof reply === 'object' && !Array.isArray(reply) ? { ...reply, ...leftCarried } : reply);
      const usedFrames = frames.length ? frames : (Array.isArray(pinned.foundFrames) ? pinned.foundFrames : []);
      const truth = (reply, { clean } = {}) => cardTruth(reply, { records, plan, framedCard: pinned.framedCard ?? [], origin, unplaced: pinned.unplacedCard ?? [], clean });
      let billingUnsplit = false;
      // STRIPECARD01431: what this pass wrote of the card and all that is written so far, where a further pass is due
      // (set inside perform; read after this pass's own gate has returned). And that pass: null where there is none (no
      // card box written by this pass, the bound reached, or a pass that found no box left to plan).
      let passWrote = null;
      const nextCardPass = async ({ names, so, zipSaid = false }) => {
        const pass = Number.isInteger(inner.pass) ? inner.pass : 1;
        const rows = (Array.isArray(names) ? names : []).map(name => plan[fields.indexOf(name)]).filter(row => row?.role === 'card');
        if (typeof command.records.card !== 'string' || !rows.length || pass >= CARD_PASSES) return null;
        const next = { ...command, records: { card: command.records.card, ...(billingAll ? { billing: command.records.card } : {}) }, ...(usedFrames.length ? { frames: usedFrames.map(row => ({ ...row })) } : {}) };
        delete next.documents;
        const found = !frames.length && usedFrames.length ? usedFrames.map(row => ({ selector: row.selector, origin: row.origin })) : completed?.foundFrames ?? null;
        const doneParts = [...billingDone, ...rows.map(row => billingPartOf(row)).filter(Boolean)];
        const again = () => run({ ...next }, { fields: so.fields, fieldCount: so.fields.length, records: so.records, ...(found ? { foundFrames: found } : {}), ...leftCarried }, null,
          { ...inner, pass: pass + 1, continued: true,
            cardDoneLabels: [...cardDoneLabels, ...rows.filter(row => !billingPartOf(row)).flatMap(row => row.fields)], billingDoneParts: doneParts });
        let more = await again();
        // (The late box: see LATE_BOX_WAITS_MS. Only the first further pass of a fill into a frame, for a card that has a
        // billing address saved and whose postal code no pass has written.)
        // (A card with a billing address has a ZIP to WRITE: all the waits. One with none can only be told of the box: the
        // first two, 0.6 s. A first pass that already saw the box empty waits for nothing.)
        const hasBilling = (records.find(record => record.role === 'card')?.fields ?? []).filter(label => personalFieldMeaning('card', label) === 'billing address').length === 1;
        if (more === NOTHING_MORE && pass === 1 && usedFrames.length > 0 && !doneParts.includes('postal code') && zipSaid !== true) {
          for (const wait of Array.isArray(lateBoxWaits) ? lateBoxWaits.slice(0, hasBilling ? 4 : 2) : []) {
            await new Promise(resolve => { const timer = setTimeout(resolve, Math.min(Math.max(Number(wait) || 0, 0), 2_000)); timer.unref?.(); });
            more = await again();
            if (more !== NOTHING_MORE) break;
          }
        }
        // (Follow-up 1: nothing left to plan, and the look saw the card form's postal-code box standing empty, for a card
        // with no billing address: never a plain ok: what was written, the box named, and what writes it.)
        if (more && more !== NOTHING_MORE && more.nothingMore === true) {
          return withLeft(billingTruth({ ok: true, fields: so.fields, records: so.records }, { emptyParts: [], unsplit: false, left: more.left, writtenFields: so.fields }));
        }
        if (more === NOTHING_MORE) return null;
        // (An ok answer names what was written in `fields`; the gate's own list of the EARLIER passes' boxes, which it adds
        // to every later receipt, would read beside it as if only those had been written.)
        if (more?.ok === true && Array.isArray(more.fields)) { const { writtenFields, writtenFieldCount, ...said } = more; return said; }
        // (The review's S1: a further pass that was refused: the card IS partly written, whatever that refusal says of itself.)
        if (more && typeof more === 'object' && more.ok !== true) { const { outcome, ...said } = more; return withLeft({ ...said, partial: true, retrySafe: false, ...(outcome && outcome !== 'not_sent' ? { outcome } : {}) }); }
        return more;
      };
      const billingSaid = (reply, emptyParts, writtenFields) => billingTruth(reply, { emptyParts, unsplit: billingUnsplit,
        required: pinned.billingRequired ?? [], left: pinned.unplacedBilling ?? [], writtenFields,
        readable: plan.some(row => billingPartOf(row))
          ? plan.every(row => !billingPartOf(row) || records.find(record => record.entryId === row.entryId)?.plain?.includes(row.fields[0]) === true)
          // (CARDBILLING0912: no box took the billing address, so no planned row says whether the agent may read it: the
          // card's own billing label, by POLICY (the record's plain list: a site-locked card or a hidden entry is not plain).)
          : (card => { const label = card?.fields?.find(field => personalFieldMeaning('card', field) === 'billing address');
            return label === undefined || card.plain?.includes(label) === true; })(records.find(record => record.type === 'card')) });
      let lockEvidence;
      // prepare owns cleanup on all admitted paths, including pending approval.
      // (The ruling: "the reply always names the frame": ok, partial, waiting for a person or refused by the gate alike.)
      const foundSaid = !frames.length && usedFrames.length ? usedFrames.map(row => ({ selector: row.selector, origin: row.origin })) : completed?.foundFrames ?? null;
      const withFound = reply => (foundSaid && reply && typeof reply === 'object' && !Object.hasOwn(reply, 'foundFrames') ? { ...reply, foundFrames: foundSaid } : reply);
      // STRIPECARD01431 (the approval paths): the further pass starts from the gate's own step after this pass's delivery,
      // wherever the gate runs that delivery: at once, or later, after a person's approval, when this function has long
      // returned its "waiting for a person" receipt. The step is given this pass's receipt and answers the fill's.
      //   - A pass a PERSON approved that did not finish (it stopped between two boxes) with boxes of the card's own
      //     still unwritten is not gone on from here: its next pass would hold parts of the card, ask that person again,
      //     and nobody asked for it. The receipt says what was written; the agent's own repeat asks as any fill does.
      //     Where only parts of the billing address are left (the ZIP of a processor's split element), it goes on: an
      //     address part asks nobody.
      //   - A row the gate cancelled or whose session was closed (skipped): nothing is started, here or after prepare.
      //   - What the gate said about the person's "remember this" on this pass's receipt stays on the fill's answer.
      const afterDelivery = async (receipt, about = {}) => {
        if (passWrote === null) return withFound(receipt);
        const due = passWrote;
        passWrote = null;
        if (about?.skipped === true) return withFound(receipt);
        const ownLeft = plan.some((row, index) => row.role === 'card' && !billingPartOf(row) && !due.names.includes(fields[index]));
        if (about?.approvedByPerson === true && receipt?.ok !== true && ownLeft) return withFound(receipt);
        const more = await nextCardPass(due);
        if (more === null) return withFound(receipt);
        const remembered = receipt && typeof receipt === 'object' && typeof receipt.originRemembered === 'boolean'
          ? { originRemembered: receipt.originRemembered, ...(receipt.originRemembered === false && typeof receipt.message === 'string' && typeof more.message !== 'string' ? { message: receipt.message } : {}) } : {};
        return withFound({ ...remembered, ...more, ...(remembered.originRemembered === undefined ? {} : { originRemembered: remembered.originRemembered }) });
      };
      const result = await prepare({ transferSession: command.transferSession, afterDelivery,
        priorWrittenFields: completed?.fields ?? [],
        // (FRICTION23: a planned billing row is ONE part of the card's billing address, for a box the planner read.)
        ...(plan.some(row => billingPartOf(row)) ? { billingParts: true } : {}),
        // (STRIPECARD01431: a frame the fill found itself is told to the gate exactly as one the agent named: by its origin.)
        destination: { ...(usedFrames.length ? { frameOrigins: [...new Set(usedFrames.map(row => row.origin))] } : {}), action: 'fill', origin, fields, fieldCount: plan.length, sources,
          ...(command.identityId === undefined ? {} : { identityId: command.identityId }) },
        dispose: () => pinned.dispose(), captureReview: async options => {
          const redactions = records.map(row => ({ entryId: row.entryId, values: vault.reviewRedactions?.(row.entryId) ?? [] }));
          const redactValues = [...new Set(redactions.flatMap(row => row.values))];
          const beforeRelease = () => {
            for (const row of redactions) if (row.values.length) siteLockDecision(vault.list().entries.find(entry => entry.id === row.entryId), undefined);
          };
          if (redactValues.length) beforeRelease();
          const review = await pinned.captureReview({ ...options, redactValues, beforeRelease });
          if (records.some(row => vault.list().entries.find(entry => entry.id === row.entryId)?.siteLocked === true)) validateRecords();
          lockEvidence = review.ruleEvidence;
          return review;
        },
        perform: async (check, validateReview) => {
          await validateReview(); await pinned.validate(); check(); validateRecords();
          const values = [];
          const files = [];
          // SELECTFILL01431 (the attack's F3): for a state's row into a dropdown, the same record's saved country, when
          // this plan has no country row of it: "WA" is Washington or Western Australia by the address's own country,
          // whatever the form's list holds. Released beside the row's own value, to the same box's destination, and used
          // only to choose the option; it is never written and is no field of the reply.
          const contexts = [];
          let payload;
          let filled;
          try {
            // (FRICTION23, the non-author review's N1: the card's billing text is split once for this fill, not once for
            // every box; the split is dropped with the values, below.)
            const billingSplits = new Map();
            const billingSplitOf = text => { if (!billingSplits.has(text)) billingSplits.set(text, splitBillingAddress(text)); return billingSplits.get(text); };
            for (const [index, row] of plan.entries()) {
              check(); validateRecords();
              const sourceValues = {};
              try {
                const destination = siteLockPageDestination(origin, lockEvidence?.targets?.[index]);
                siteLockDecision(vault.list().entries.find(entry => entry.id === row.entryId), destination);
                if (row.document) {
                  // PROFILES35: a document's bytes leave the vault here, beside the values, for its box only.
                  const held = vault.profileDocumentBytes(row.entryId, row.name, destination);
                  files[index] = { name: held.name, mimeType: held.mimeType, bytes: held.bytes };
                  values.push('');
                  continue;
                }
                files[index] = null;
                const countryField = stateCountryField(row, plan, records);
                for (const field of [...row.fields, ...(countryField === null ? [] : [countryField])]) sourceValues[field] = releaseBrokerValue(vault, row.entryId, field, destination);
                values.push(formatPersonalValue(row, sourceValues, { billingSplitOf }));
                if (countryField !== null && typeof sourceValues[countryField] === 'string') contexts[index] = { country: sourceValues[countryField].slice(0, 64) };
                // FRICTION23: whether the card's billing text splits at all (what the reply says of an unwritten box), and
                // for its state the country its postal code is of ("WA" by a ZIP is Washington), used only to choose the option.
                if (billingPartOf(row)) {
                  const split = billingSplitOf(sourceValues[row.fields[0]]);
                  if (split === null) billingUnsplit = true;
                  else if (billingPartOf(row) === 'state') contexts[index] = { country: billingCountryOfSplit(split) };
                }
              } finally { for (const field of Object.keys(sourceValues)) sourceValues[field] = null; }
            }
            billingSplits.clear();
            payload = JSON.stringify(values);
            if (Buffer.byteLength(payload) > 65_536) fail('broker_private_payload_invalid');
            // FRICTION23: the billing rows that have nothing to write (the text does not split, or lacks that part), known
            // here from the values themselves, so the reply is as true on the account lane, whose write answers nothing.
            const emptyBilling = plan.flatMap((row, index) => (billingPartOf(row) && values[index].trim() === '' ? [row.format] : []));
            // FRICTION23 D9 (the routing seat's ruling of 5 Dec 2026): the rows whose value the agent may not read (a hidden or
            // site-locked entry's). Their boxes are masked in page reads afterwards, whatever they are named: a profile's
            // address is planned by a box's words alone ("City", "Postcode"), and a dropdown's chosen option is no value
            // the reply scrub knows.
            { const saved = vault.list().entries;
              // (An entry that cannot be found: masked. Masking more, never less.)
              const masks = plan.map(row => { const entry = saved.find(item => item.id === row.entryId); return !row.document && (entry === undefined || row.fields.some(field => fillMasksBox(entry, field))); });
              if (masks.some(Boolean)) pinned.maskBox?.(masks); }
            const writeResult = await pinned.write(payload, { ...(documents.length ? { documents: files } : {}), ...(contexts.length ? { contexts } : {}), beforeWrite: () => {
              check(); validateRecords(); check.beforeWrite?.(); return beforeWrite({ sources });
            }, beforeRelease: () => {
              for (const [index, row] of plan.entries()) siteLockDecision(vault.list().entries.find(entry => entry.id === row.entryId),
                siteLockPageDestination(origin, lockEvidence?.targets?.[index]));
              check.beforeRelease?.();
            } });
            // (BROWSERFILL: a browser fill that changed a field outside the plan says so: exposure unknown, never claimed false.)
            // SELECTFILL01431: a dropdown the page put back is named (notStuck), with what it means and what to do.
            // LOSTWRITE01431: a box the page emptied or put other text in, a moment after the write, is named (notKept, with
            // one word for what it holds), never counted as written; what to do comes with it. Said as not_stuck is.
            if (writeResult?.ok === false && writeResult.code === 'not_kept') {
              const { message, action } = withBrokerDenial({ ok: false, code: 'not_kept' });
              const { emptyParts, ...kept } = writeResult;
              return billingSaid(namePartTruth(truth(withCompleted({ ...kept, reason: 'not_kept', message, next: action, submitted: false }, completed)), emptyParts, [], pinned.unplacedName), emptyBilling, []);
            }
            if (writeResult?.ok === false && writeResult.code === 'not_stuck') {
              const { message, action } = withBrokerDenial({ ok: false, code: 'not_stuck' });
              const { emptyParts, ...stuck } = writeResult;
              return withLeft(billingSaid(namePartTruth(truth(withCompleted({ ...stuck, reason: 'not_stuck', message, next: action, submitted: false }, completed)), emptyParts, [], pinned.unplacedName), emptyBilling, []));
            }
            // (STRIPECARD01431: boxes the page itself marks invalid once written. Said under the partial code, with which
            // boxes; never ok. The fill does not go on: the rest waits for a person to look.)
            if (writeResult?.ok === false && writeResult.code === 'marked_invalid') {
              const written = [...new Set([...(completed?.fields ?? []), ...(writeResult.writtenFields ?? [])])];
              const marked = (Array.isArray(writeResult.markedInvalid) ? writeResult.markedInvalid : []).filter(name => typeof name === 'string').slice(0, 32);
              const gone = (Array.isArray(writeResult.emptied) ? writeResult.emptied : []).filter(name => typeof name === 'string').slice(0, 32);
              return { ok: false, code: 'broker_personal_autofill_partial', reason: 'broker_personal_autofill_partial', partial: true, writtenFields: written, writtenFieldCount: written.length,
                ...(marked.length ? { markedInvalid: marked } : {}), ...(gone.length ? { emptied: gone } : {}), records: { ...(completed?.records ?? {}), ...Object.fromEntries(selected) },
                why: [marked.length ? `The page itself marks ${marked.length === 1 ? 'this box' : 'these boxes'} invalid after the fill wrote ${marked.length === 1 ? 'it' : 'them'}: ${marked.join(', ')}. The values are as saved; the page's own check does not accept ${marked.length === 1 ? 'it' : 'them'}.` : null,
                  gone.length ? `The page no longer holds what the fill wrote into ${gone.length === 1 ? 'this box' : 'these boxes'}: ${gone.join(', ')} (it built the box again, or emptied it).` : null].filter(Boolean).join(' '),
                next: 'Read the page\'s own message beside the box (describe, or read). If the saved value is wrong, the person corrects the entry; nothing was submitted, and the other boxes named in writtenFields hold their values.',
                secretExposed: false, retrySafe: false, submitted: false, systemClipboardUsed: false, ...leftCarried };
            }
            if (writeResult?.ok === false) {
              const { stoppedClean, ...stoppedResult } = writeResult; // (the port's own word to this module; no part of a reply)
              const stopped = { ...truth(withCompleted({ ...stoppedResult, secretExposed: writeResult.secretExposed === null ? null : false, submitted: false }, completed), { clean: stoppedClean === true }), ...leftCarried };
              // (STRIPECARD01431: a pass the page changed under, BETWEEN two boxes, every box it wrote read back as written
              // (the port's stoppedClean): the rest goes in a further pass, once this pass's own gate has finished.)
              if (writeResult.code === 'broker_personal_autofill_partial' && stoppedClean === true && writeResult.secretExposed !== null) {
                passWrote = { names: writeResult.writtenFields, so: { fields: [...new Set([...(completed?.fields ?? []), ...(writeResult.writtenFields ?? [])])], records: { ...(completed?.records ?? {}), ...Object.fromEntries(selected) } } };
              }
              return stopped;
            }
            // (FRICTION23: a billing part the saved text does not have was left as it is, and is no field of this fill.)
            const lacking = new Set(emptyBilling);
            const wrote = fields.filter((name, index) => !lacking.has(plan[index].format));
            filled = { ok: true, filled: true, fieldCount: (completed?.fieldCount ?? 0) + wrote.length,
              fields: [...(completed?.fields ?? []), ...wrote],
              records: { ...(completed?.records ?? {}), ...Object.fromEntries(selected) },
              // PROFILES35: profile fields left unfilled by name, with why (closed codes; never a value).
              ...(Array.isArray(pinned.refused) && pinned.refused.length ? { refused: pinned.refused.map(row => ({ field: row.field, code: row.code })) } : {}),
              // (STRIPECARD01431: where no frame was named and the fill found the card's own: which, by selector and origin.)
              ...(!frames.length && usedFrames.length ? { foundFrames: usedFrames.map(row => ({ selector: row.selector, origin: row.origin })) } : completed?.foundFrames ? { foundFrames: completed.foundFrames } : {}),
              secretExposed: false, submitted: false, systemClipboardUsed: false };
            filled = namePartTruth(truth(filled), writeResult?.emptyParts, [...(completed?.fields ?? []), ...(writeResult?.writtenFields ?? [])], pinned.unplacedName);
            const cleanBefore = filled.ok === true;
            // (Round 2: the contact boxes of a card frame left empty: said on the answer, ok or not, by part and why.)
            filled = withLeft(billingSaid(filled, emptyBilling, [...(completed?.fields ?? []), ...(writeResult?.writtenFields ?? wrote)]));
            // (STRIPECARD01431: the card went into a frame: a box the page added in answer, a processor's ZIP, is written in a
            // further pass, once this pass's own gate has finished. A fill into the page's own document asks nothing more.)
            // (Follow-up 1: a pass whose only lack is the ZIP of a card with no billing address finished its own boxes: a box of the
            // card's own that the page adds afterwards is still written; the lack is said again by whichever pass answers.)
            const bareZip = filled.ok !== true && cleanBefore && Array.isArray(filled.notWritten) && filled.notWritten.length > 0 && filled.notWritten.every(row => row.why === BILLING_LEFT_WHY.no_billing_address);
            if ((filled.ok === true || bareZip) && usedFrames.length > 0) passWrote = { names: wrote, so: { fields: [...(completed?.fields ?? []), ...wrote], records: { ...(completed?.records ?? {}), ...Object.fromEntries(selected) } }, ...(bareZip ? { zipSaid: true } : {}) };
          } finally { values.fill(null); contexts.fill(null); payload = null; for (const file of files) file?.bytes?.fill(0); files.length = 0; }
          return afterFill ? afterFill(filled) : filled;
        } });
      target = null;
      // (A gate that runs no step of the caller's, an older one or a test's: the next pass starts here, as before the step.)
      if (passWrote !== null) { const due = passWrote; passWrote = null; const more = await nextCardPass(due); if (more !== null) return withFound(more); }
      return withFound(withCompleted(result, completed));
    } catch (error) {
      await target?.dispose().catch(() => {});
      // (STRIPECARD01431: a further pass that found no box left to plan: the fill's answer is the earlier pass's.)
      if (inner.continued === true && !plannedPass && error?.code === 'apc_broker_autofill_mapping_missing') {
        const left = (Array.isArray(error.unplacedBilling) ? error.unplacedBilling : []).filter(row => row?.why === 'no_billing_address' && row.part === 'postal code').slice(0, 1);
        return left.length ? Object.freeze({ nothingMore: true, left: Object.freeze(left.map(row => Object.freeze({ part: row.part, why: row.why,
          ...(typeof row.frame?.selector === 'string' && typeof row.frame?.origin === 'string' ? { frame: Object.freeze({ selector: row.frame.selector, origin: row.frame.origin }) } : {}),
          ...(row.addressRoute === true ? { addressRoute: true, asks: Object.freeze([...(Array.isArray(row.asks) ? row.asks : [])].filter(part => typeof part === 'string').slice(0, 12)) } : {}) }))) }) : NOTHING_MORE;
      }
      const allowed = new Set(['broker_site_locked', 'broker_locked', 'broker_personal_selection_required', 'broker_personal_selection_invalid', 'broker_profile_document_missing', 'broker_profile_documents_account_unsupported',
        'broker_personal_fields_missing', 'broker_personal_autofill_invalid', 'broker_entry_changed',
        'broker_transfer_capacity', 'broker_transfer_session_invalid', 'broker_personal_plan_invalid']);
      // SELECTFILL01431: a dropdown the saved value chooses no single option of: which, the box's part, and its options.
      const choice = brokerChoiceRefusal(error, { field: typeof error?.field === 'string' ? error.field : null });
      if (choice) return withCompleted({ ...choice, reason: choice.code, submitted: false }, completed);
      const code = allowed.has(error?.code) || /^apc_broker_autofill_[a-z_]+$/u.test(error?.code ?? '')
        ? error.code : 'broker_personal_autofill_refused';
      return withCompleted({ ok: false, code, reason: code, ...refusalDetail(error, code), secretExposed: false,
        message: 'Personal autofill was refused. Check the selected records, destination and field matching; values are not returned.' }, completed);
    }
  };
  return command => run(command);
}
