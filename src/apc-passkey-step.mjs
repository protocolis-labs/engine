// Passkey steps (D-526 piece 1): what an agent is told when a page asks for a
// passkey, the same on every kernel.
//
// A biometric can only be given on the device that holds the key, in that
// device's own prompt; no agent presses a fingerprint, on any OS. So APC never
// depends on it: the reply says what the step needs, lists the page's other
// ways in as controls the agent can press (a code by text or app, a password,
// "try another way"; a code handed to the agent is typeable since D-521), and
// says what a person can do. The kernel's ceremony environment (Chrome:
// apc-passkey-chrome.mjs) makes sure the page's request never waits on a
// prompt no one can see.
//
// passkeyStepSurface runs in the page — on Chrome in APC's isolated world,
// through the runtime's own isolated read (never page.evaluate, which runs in
// the page's main world; no isolated world, no read); on the Firefox lane the
// way that lane reads its pages today (the lane's page.evaluate) — reading page
// words and control labels only, never an input's value. On a page that never
// says a passkey word it answers null after one textContent read.

export const PASSKEY_STEP_SCHEMA = 'apc-passkey-step.v1';
export const PASSKEY_NEEDS = 'a person on the device that holds the passkey, in a visible browser';
export const PASSKEY_ALTERNATIVE_KINDS = Object.freeze(['another-way', 'code', 'password', 'dismiss']);

// The page function. Self-contained: it is serialized into the page.
// `options.password` (PASSKEYCAPTURE0108): asked only while the broker's own sign-in on this site is on record (automatic
// capture); a page with no passkey words then answers its origin and whether a password box is shown (a boolean: no
// value, no label), instead of null. Without it the answers are exactly as before.
export function passkeyStepSurface(options) {
  const body = document.body;
  if (!body) return null;
  const CUE = /pass ?keys?|security keys?|webauthn|face ?id|touch ?id|windows hello|fingerprint|face recognition|screen lock|biometric/iu;
  const raw = body.textContent ?? '';
  if (!CUE.test(raw.length > 400_000 ? raw.slice(0, 400_000) : raw)) {
    if (options?.password !== true) return null;
    const shown = [...document.querySelectorAll('input[type="password"]')].slice(0, 16).some(el => el.getClientRects().length > 0);
    return { schema: 'apc-passkey-page.v1', origin: location.origin, passwordShown: shown };
  }
  const visible = el => {
    if (!el || el.getClientRects().length === 0 || el.closest('[inert],[aria-hidden="true"]')) return false;
    for (let at = el; at; at = at.parentElement) {
      const style = getComputedStyle(at);
      if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') return false;
    }
    return true;
  };
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const labelOf = el => norm(el.getAttribute('aria-label') || el.innerText
    || (el.matches('input[type="submit"],input[type="button"]') ? el.value : '') || el.getAttribute('title') || '');
  const KEY = '(?:pass ?keys?|security keys?|face ?id|touch ?id|windows hello|fingerprint|face recognition|screen lock|biometrics?)';
  const PROMPT = new RegExp([
    `\\b(?:use|using|try|verify(?: it.?s you| your identity)? with|confirm(?: it.?s you)? with|sign(?:ing)? ?in with|log(?:ging)? ?in with|continue with|authenticate with|unlock with)\\s+(?:a |an |your |the |this )?(?:saved |device.?s? )?${KEY}`,
    '\\b(?:waiting for|insert|touch|tap|plug in|connect)\\s+(?:your |a |the )?(?:pass ?key|security key)',
    '\\bpass ?key (?:verification|required|sign.?in|log.?in|authentication|prompt|request)',
    '\\bverify (?:it.?s you|your identity)\\b[^.\\n]{0,60}\\bpass ?key',
  ].join('|'), 'iu');
  const REGISTER = /\b(?:create|set up|setup|add|save|register|make)\s+(?:a |an |your )?(?:new )?pass ?key\b/iu;
  const FAILED = /\b(?:couldn.?t|could not|can.?t|cannot|unable to|failed to|didn.?t|did not)\s+(?:verify|sign you in|log you in|use (?:your |the |a )?pass ?key|complete|authenticate|find (?:a |your |any )?pass ?key)|\b(?:pass ?key|verification|authentication|security key)\s+(?:failed|was cancell?ed|was not completed|timed out|didn.?t work|error)|\bno pass ?keys? (?:available|found|were found|on this device)|\b(?:operation|request) (?:was )?(?:not allowed|cancell?ed|timed out)|\bsomething went wrong|\btry again\b/iu;
  const controls = [...document.querySelectorAll('button,input[type="submit"],input[type="button"],a[href],[role="button"],[role="link"],[role="menuitem"],[role="tab"],[role="option"]')]
    .slice(0, 600).filter(el => visible(el) && !el.disabled && el.getAttribute('aria-disabled') !== 'true');
  const labels = new Set(controls.map(labelOf).filter(Boolean).map(label => label.toLowerCase()));
  // The page's own words that are not a control's label: where a prompt is said.
  const lines = `${body.innerText ?? ''}`.normalize('NFKC').slice(0, 12_000).split(/\n+/u).map(norm)
    .filter(line => line && !labels.has(line.toLowerCase())).slice(0, 200);
  const headed = [...document.querySelectorAll('h1,h2,h3,[role="heading"],legend,dialog[open],[role="dialog"],[role="alertdialog"]')]
    .slice(0, 80).filter(visible).map(el => norm(el.innerText).slice(0, 400));
  const passwordShown = [...document.querySelectorAll('input[type="password"]')].some(visible);
  const said = lines.find(line => PROMPT.test(line)) ?? null;
  const registerSaid = said === null ? lines.find(line => REGISTER.test(line)) ?? null : null;
  const prompt = said ?? registerSaid;
  // (asked with options.password, a page that is no passkey step still says its origin and whether a password box shows)
  const plainPage = () => (options?.password === true ? { schema: 'apc-passkey-page.v1', origin: location.origin, passwordShown } : null);
  if (prompt === null) return plainPage();
  // A password page that offers a passkey beside its password is not a
  // passkey step: the step is a page whose heading or dialog asks for one.
  if (passwordShown && !headed.some(text => PROMPT.test(text) || REGISTER.test(text))) return plainPage();
  const purpose = said === null ? 'register' : 'sign-in';
  const KIND = [
    ['another-way', /\b(?:try|use|choose|select|pick|sign in|log in|verify)\s+(?:another|a different|other)\s+(?:way|method|option)s?\b|\bother (?:ways?|options?|methods?)\b|\bmore (?:ways?|options?)\b|\b(?:sign|log) ?in (?:another|a different) way\b|\bdifferent (?:way|method)\b/iu],
    ['password', /\b(?:use|enter|with|sign in with|log in with|type)\s+(?:your |a |my )?password\b|\bpassword instead\b/iu],
    ['code', /\b(?:send|get|text|email|receive|use|enter)\s+(?:me\s+)?(?:a |an |the |my |your )?(?:(?:one.?time|verification|security|sign.?in|login|6.?digit|backup|recovery|authenticator)\s+)?(?:code|passcode|otp|sms|text message)\b|\bauthenticator app\b|\b(?:text message|sms|email (?:me )?a (?:code|link)|recovery code|backup code)\b/iu],
  ];
  const DISMISS = /^(?:not now|skip|skip for now|maybe later|no thanks|cancel|remind me later|continue without(?: a)? pass ?key|do this later)$/iu;
  const route = new RegExp(KEY, 'iu');
  const alternatives = [];
  const seen = new Set();
  for (const el of controls) {
    const label = labelOf(el);
    if (!label || label.length > 80 || seen.has(label.toLowerCase())) continue;
    let kind = KIND.find(([, pattern]) => pattern.test(label))?.[0] ?? null;
    if (kind === null && purpose === 'register' && DISMISS.test(label)) kind = 'dismiss';
    if (kind === null) continue;
    // The passkey route itself is not another way in.
    if (route.test(label) && !/\b(?:another|other|different|instead)\b/iu.test(label)) continue;
    seen.add(label.toLowerCase());
    alternatives.push({ phrase: label, kind });
    if (alternatives.length >= 6) break;
  }
  return {
    schema: 'apc-passkey-step.v1', origin: location.origin, purpose,
    says: prompt.slice(0, 160),
    failed: lines.some(line => FAILED.test(line)) || headed.some(text => FAILED.test(text)),
    passwordShown, alternatives,
  };
}

const plainString = (value, max) => typeof value === 'string' && value.length > 0 ? value.slice(0, max) : null;

// The surface's answer, checked: page words become bounded strings, nothing
// else crosses (a page cannot add keys to the reply).
// The page's own facts a surface read gave (PASSKEYCAPTURE0108): { origin, passwordShown } from a step or a plain page.
export function checkedPasskeyPage(value) {
  if (!value || typeof value !== 'object' || ![PASSKEY_STEP_SCHEMA, 'apc-passkey-page.v1'].includes(value.schema)) return null;
  return Object.freeze({ origin: plainString(value.origin, 200), passwordShown: value.passwordShown === true });
}
export function checkedPasskeyStep(value) {
  if (!value || typeof value !== 'object' || value.schema !== PASSKEY_STEP_SCHEMA) return null;
  const purpose = value.purpose === 'register' ? 'register' : 'sign-in';
  const alternatives = (Array.isArray(value.alternatives) ? value.alternatives : []).slice(0, 6)
    .map(row => ({ phrase: plainString(row?.phrase, 80), kind: PASSKEY_ALTERNATIVE_KINDS.includes(row?.kind) ? row.kind : null }))
    .filter(row => row.phrase !== null && row.kind !== null);
  return Object.freeze({ origin: plainString(value.origin, 200), purpose, says: plainString(value.says, 160),
    failed: value.failed === true, passwordShown: value.passwordShown === true, alternatives: Object.freeze(alternatives) });
}

// The fields a reply carries for a passkey step. `ceremony` is what the
// kernel's environment knows about this page:
//   state  'declined'    APC answers every ceremony at once with a refusal
//                        (nothing here holds a passkey for the page);
//          'armed'       the broker's passkey for `rpId` answers the page's
//                        next ceremony;
//          'person'      a person acts in a visible browser (no environment);
//          'unavailable' this kernel cannot answer or bound the ceremony;
//   answered  true when the broker's passkey answered this step's own ceremony
//             (a sign-in's assertion, a registration's new credential) for
//             this page's site;
//   unexpected  'unexpected_registration' when the page made a credential
//             during a sign-in window (the broker disarmed at once): failed.
// `handoff`: what a person (and the broker) can do here.
// 0.10.14 item 11: the page's own way to its password sign-in, by its words: a password way first, else "another way".
export function passkeyPasswordWay(step) {
  const rows = Array.isArray(step?.alternatives) ? step.alternatives : [];
  return (rows.find(row => row?.kind === 'password') ?? rows.find(row => row?.kind === 'another-way'))?.phrase ?? null;
}

export function passkeyReplyFields(step, { ceremony = { state: 'unavailable' }, sinceMs = 0, handoff = null } = {}) {
  // PASSKEYREG01015 (a reviewer's ruling of 2 Dec 2026): a press answers stored (succeeded), failed or not known yet, never a bare
  // "waiting": nothing answered yet is not known, and says so.
  // (An armed broker answers the next request whatever an earlier one said: not known yet, before an earlier failure counts.)
  const status = ceremony.unexpected ? 'failed' : ceremony.answered === true ? 'succeeded'
    : ceremony.state === 'armed' || ceremony.state === 'person' ? 'not known yet'
      : ceremony.state === 'ended' || ceremony.state === 'declined' || step.failed ? 'failed' : 'not known yet';
  // 0.10.14 item 11: a sign-in the broker's passkey cannot answer, with a password login saved for the site (the hand-off's
  // `password` route, offered only then): the saved password leads, through the page's own way to it; the device second.
  const way = passkeyPasswordWay(step);
  const passwordFirst = step.purpose === 'sign-in' && typeof handoff?.password === 'string'
    && ceremony.state !== 'armed' && ceremony.state !== 'person';
  // (An arming window that ended is said with its time and how to arm again, never "a person on the device".)
  const endedAt = ceremony.state === 'ended' && Number.isFinite(ceremony.endedAt) ? new Date(ceremony.endedAt).toISOString().slice(11, 19) + 'Z' : null;
  const endedAction = ceremony.endedKind === 'register' ? 'register' : 'sign-in';
  // (ROUTEORDER01015, census #1: with no saved password, the page's own other way in still comes before the person on the device:
  // a password link, "Try another way", or on a registration offer its "Not now".)
  const rows = Array.isArray(step.alternatives) ? step.alternatives.filter(row => typeof row?.phrase === 'string' && row.phrase.trim()) : [];
  // (Round 2, the verify's M5: a code choice is no route of the agent's own: the code goes to the person's phone or mail and
  // only they can give it. It is never offered here; only a way in that needs no person is.)
  // (Round 3, the routing seat's ruling: each route's condition is computed where the reply is built. The owner hands its
  // checked facts with the hand-off (`handoff.facts`, not part of the reply). A SIGN-IN: the broker's own passkey held for
  // the site leads (brokerPasskey answers the page); a saved password login leads through passwordFirst; the vault locked
  // and openable with no prompt: brokerUnlock first, then the step again; otherwise no route of the agent's own is offered
  // (the page's password link or "Try another way" ends at signIn, which has no login here): the device, as before. A
  // REGISTRATION offer keeps its own "Not now".)
  const facts = handoff?.facts ?? null;
  // (The hand-off's broker route itself says it: the owner names the sign-in op there only where the vault holds the passkey.)
  const held = facts?.held ?? (typeof handoff?.broker === 'string' && handoff.broker.startsWith('{"op":"brokerPasskey","action":"sign-in"'));
  const heldFirst = step.purpose === 'sign-in' && held === true && typeof handoff?.broker === 'string'
    && ceremony.state !== 'armed' && ceremony.state !== 'person';
  const unlockFirst = step.purpose === 'sign-in' && facts?.vaultOpen === false && facts?.unlockable === true
    && ceremony.state !== 'armed' && ceremony.state !== 'person';
  const otherWay = step.purpose === 'register' ? rows.find(row => row.kind === 'dismiss') ?? null : null;
  const needs = status === 'succeeded' ? null
    : endedAt ? `the broker's ${endedAction === 'register' ? 'registration' : 'sign-in'} window ended at ${endedAt}; arm it again with {"op":"brokerPasskey","action":"${endedAction}"} and press the page's own button within ${endedAction === 'register' ? 'five minutes' : '60 s'}`
    : ceremony.state === 'armed' ? `the page's own passkey button: the broker's passkey for ${ceremony.rpId ?? 'this site'} answers its next request`
      : ceremony.state === 'person' ? 'the person at the visible browser'
        : heldFirst ? `${handoff.broker.split(': ')[0]}, then the page's own passkey button: the vault holds the broker's own passkey for this site; otherwise ${PASSKEY_NEEDS}`
        : passwordFirst ? `the saved password for this site, through the page's own ${way ? `"${way}"` : 'password sign-in'}, then signIn; otherwise ${PASSKEY_NEEDS}`
          : unlockFirst ? `the broker vault is locked: {"op":"brokerUnlock"} opens it with the saved passphrase, no prompt; then look at this step again (a saved password or the broker's own passkey for this site may then lead); otherwise ${PASSKEY_NEEDS}`
          : otherWay ? `the page's own "${otherWay.phrase}" (clickPhrase) to go on without a passkey; otherwise ${PASSKEY_NEEDS}`
            : PASSKEY_NEEDS;
  const challenge = { kind: 'passkey', purpose: step.purpose, status,
    ...(ceremony.unexpected ? { reason: ceremony.unexpected } : {}),
    ...(needs ? { needs } : {}), since: Math.max(0, Math.round(sinceMs)),
    ...(step.says ? { says: step.says } : {}),
    ...(ceremony.state === 'unavailable' ? { bounded: false } : {}) };
  return {
    challenge,
    ...(status !== 'succeeded' && step.alternatives.length > 0 ? { alternatives: step.alternatives.map(row => ({ ...row })) } : {}),
    ...(status !== 'succeeded' && handoff ? { handoff: { ...handoff } } : {}),
  };
}

// First sight and outcome per document: `since` counts from the first reply
// that saw the step on this document; a new document starts again.
export function createPasskeyStepTracker({ clock = Date.now } = {}) {
  const seen = new Map();
  return {
    see(documentKey) {
      if (!seen.has(documentKey)) {
        seen.set(documentKey, { firstAtMs: clock() });
        while (seen.size > 32) seen.delete(seen.keys().next().value);
      }
      return seen.get(documentKey);
    },
    get(documentKey) { return seen.get(documentKey) ?? null; },
    forget(documentKey) { seen.delete(documentKey); },
  };
}
