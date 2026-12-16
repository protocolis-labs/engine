// ROUTEORDER01015 (0.10.15 item 2, the routing seat's row of 6 Dec 2026; the owner: "Why do we need to open the window every 5
// minutes?" (1 Dec) and "durable, thorough, methodical, generic solutions that don't cause whack-a-mole effects" (6 Dec)).
// The gate line: NO REPLY OFFERS A WINDOW OR A PERSON AHEAD OF A ROUTE THAT NEEDS NEITHER (under default settings).
//
// One place decides the order of the routes a reply offers: by what each needs of anyone but the agent.
//   none   - nothing at all: it happens by itself (wait, retry once the page has loaded);
//   agent  - an op the agent sends itself ({"op":"brokerUnlock"}, signIn, describe, press Tab);
//   window - a browser window put on screen (handoff show), which a person then looks at;
//   person - a person acts or decides (approves in apc relay, unlocks in apc broker, answers a question).
// A reply that offers routes builds its `next` with routeNext: the routes in that order, a route's own words unchanged,
// stable within one kind (the order a reply gives two agent routes is kept). Words that are not a route (what happened,
// a warning) go in `lead` before the routes or `tail` after them.
//
// The guard reads a reply's words back (routesOutOfOrder): it fails a `next` whose sentence asking for a window or a
// person stands before a sentence naming an op the agent can send. It lists what is plain (the ops of AGENT_OPS, the
// person and window wordings below), never what is forbidden; a sentence it cannot read is no route and never fails.
export const ROUTE_NEEDS = Object.freeze(['none', 'agent', 'window', 'person']);
const rank = needs => ROUTE_NEEDS.indexOf(needs);

/** The routes in the order of what they need (none, agent, window, person), stable within one kind. */
export function orderRoutes(routes) {
  if (!Array.isArray(routes)) throw new TypeError('routes must be an array');
  for (const route of routes) {
    if (route === null || typeof route !== 'object' || rank(route.needs) < 0 || typeof route.say !== 'string' || route.say.trim() === '') {
      throw new TypeError('each route is { needs: none|agent|window|person, say: words }');
    }
  }
  return Object.freeze(routes.map((route, at) => ({ route, at }))
    .sort((a, b) => rank(a.route.needs) - rank(b.route.needs) || a.at - b.at).map(({ route }) => route));
}

/** A reply's `next`: its lead, the routes in order, its tail; one space between. */
export function routeNext(routes, { lead = '', tail = '' } = {}) {
  return [lead, ...orderRoutes(routes).map(route => route.say.trim()), tail].map(text => `${text ?? ''}`.trim()).filter(Boolean).join(' ');
}

// The ops an agent sends itself, as the engine's replies name them (a JSON op, or the op's name as a word).
export const AGENT_OPS = Object.freeze(['signIn', 'brokerUnlock', 'brokerFind', 'brokerByTitle', 'brokerPrivateFill', 'brokerFill',
  'brokerPersonalFill', 'brokerPasskey', 'identitySetup', 'identityConnect', 'describe', 'read', 'find', 'extract', 'observe',
  'press', 'clickPhrase', 'click', 'fill', 'check', 'select', 'navigate', 'waitFor', 'settle', 'scroll', 'dismiss', 'focus',
  'challengeResolve', 'holdChallenge', 'finish']);
// (An op as the engine writes it, or with the capital a sentence gives its first word: "Describe the form".)
const OP_WORD = new RegExp(`\\{\\s*"op"\\s*:|\\b(?:${AGENT_OPS.map(op => `[${op[0].toUpperCase()}${op[0]}]${op.slice(1)}`).join('|')})\\b(?!\\s*(?:is|was)\\s+off)`, 'u');
const PERSON = /\b(?:a|the|your)\s+person\b|\bthe person's\b|\byour user\b|\bask (?:the|your) (?:person|user)\b|\bapc (?:relay|broker)\b|\bby hand\b|\bon (?:their|your) (?:device|phone)\b/iu;
const WINDOW = /\bhandoff show\b|"action"\s*:\s*"show"|\bvisible browser\b|\bbrowser window\b|\bwindow (?:opened|on screen)\b|\bopen(?:s|ed)? (?:a|the) (?:browser )?window\b|\bon (?:their|your) screen\b/iu;
// "do not / never ..." sentences forbid; they offer no route.
const FORBIDS = /^\s*(?:do not|don't|never)\b/iu;

/** What one sentence asks for: person, window or agent; null when it offers no route the guard can read. */
export function sentenceNeeds(sentence) {
  const text = `${sentence ?? ''}`;
  if (FORBIDS.test(text)) return null;
  if (PERSON.test(text)) return 'person';
  if (WINDOW.test(text)) return 'window';
  if (OP_WORD.test(text)) return 'agent';
  return null;
}

/** A `next`'s sentences (a JSON op's own dots and the punctuation inside quotes never split one). */
export function nextSentences(next) {
  const text = `${next ?? ''}`;
  const out = [];
  let start = 0, depth = 0, quoted = false;
  for (let at = 0; at < text.length; at += 1) {
    const sign = text[at];
    if (sign === '"' && text[at - 1] !== '\\') quoted = !quoted;
    else if (!quoted && (sign === '{' || sign === '(')) depth += 1;
    else if (!quoted && (sign === '}' || sign === ')')) depth = Math.max(0, depth - 1);
    else if (!quoted && depth === 0 && /[.;!?]/u.test(sign) && (at + 1 === text.length || /\s/u.test(text[at + 1]))) {
      out.push(text.slice(start, at + 1).trim());
      start = at + 1;
    }
  }
  if (text.slice(start).trim()) out.push(text.slice(start).trim());
  return out.filter(Boolean);
}

// A sentence that goes on from the one before ("Then brokerTransferComplete ...", "once it is approved, signIn again") is the
// same route's next step, never a route of its own: a person's approval followed by the op it unblocks is in order.
const CONTINUES = /^\s*(?:then|and then|after(?:wards| that)?|once|when (?:it|they|that|the person)|next,)\b/iu;

/** The guard: the first sentence asking for a window or a person that stands before a route the agent sends itself; null when in order. */
export function routesOutOfOrder(next) {
  if (typeof next !== 'string') return null;
  const sentences = nextSentences(next);
  const needs = sentences.map((sentence, at) => (at > 0 && CONTINUES.test(sentence) ? null : sentenceNeeds(sentence)));
  for (let at = 0; at < sentences.length; at += 1) {
    if (needs[at] !== 'window' && needs[at] !== 'person') continue;
    const later = needs.findIndex((kind, after) => after > at && kind === 'agent');
    if (later >= 0) return { first: sentences[at], needs: needs[at], before: sentences[later] };
  }
  return null;
}

// Census #21 (the owner's case 3): a control a modal, a consent layer or a named dialog covers. The keyboard reaches a control
// behind a layer headless, and dismiss closes the layer as a person does: both the agent's own, in that order.
export const DIALOG_COVER_NEXT = routeNext([{ needs: 'agent', say: '{"op":"dismiss"} closes it as a person would (its own close, or Escape);' },
  { needs: 'agent', say: 'or reach this control by keyboard: {"op":"press","key":"Tab"} (Shift+Tab goes back) until focus names it, then {"op":"press","key":"Enter"}.' }],
{ lead: 'A dialog is open over this control; it was not pressed.' });

// Round 2 (the verify's N2): a native <dialog> opened modal makes the page behind it inert, so no key reaches the control
// there; only dismiss is said.
export const MODAL_DIALOG_COVER_NEXT = routeNext([{ needs: 'agent', say: '{"op":"dismiss"} closes it as a person would (its own close, or Escape), then press the control again.' }],
{ lead: 'A dialog is open over this control; it was not pressed.' });
/** Which of the two: a native modal dialog (inert behind it) or any other dialog layer. */
export const dialogCoverNext = cover => (cover !== null && typeof cover === 'object' && cover.tag === 'dialog' && cover.modal === true ? MODAL_DIALOG_COVER_NEXT : DIALOG_COVER_NEXT);

/** The delivered reply: a control_covered with no next of its own, whose cover or blocking layer is a dialog, says DIALOG_COVER_NEXT. */
export function coveredSay(reply) {
  if (reply === null || typeof reply !== 'object' || Array.isArray(reply) || reply.reason !== 'control_covered') return reply;
  if (reply.next !== undefined && reply.next !== null && reply.next !== '') return reply;
  const layer = value => value !== null && typeof value === 'object' && (value.modal === true || value.consent === true || value.kind === 'consent' || typeof value.dialog === 'string');
  return layer(reply.coveredBy) || layer(reply.blocking) ? { ...reply, next: dialogCoverNext(reply.coveredBy) } : reply;
}
