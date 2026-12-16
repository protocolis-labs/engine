// GOOGLESIGNIN1212 part 4, T11, T12, T13, T14, T17, F5, F6 (builder a reviewer, 12 Dec 2026;
// aligned to GOOGLESTALL-ADVISOR-ANSWER.md, ASTRA-ADVISOR-REVIEW-3.md, and Leader's 13:12Z gate):
//
// Every stop on a provider's or a relying site's sign-in page is a NAMED step, NEVER "unclassified".
// Pure: no page, no vault, no network. Masks email addresses in every logged title/heading (F6).
//
// Gate items enforced here:
//  - Gate (5) ONE shared consent decision (`classifyConsentText`): strips email addresses BEFORE matching so `gmail` in
//    `alice@gmail.com` NEVER triggers the Gmail permission check! Accepts `basic` ONLY when the consent list positively
//    names basic-only items (name, email address, profile picture) AND contains NO extra
//    permission items (date of birth, phone, address, drive, docs, calendar, contacts, gmail/mail, repos, etc.) AND no
//    unrecognized scope bullet items. Anything extra or unreadable returns `extra` / `unreadable` -> asks in chat!
//  - Gate (7) `browser_refused` ONLY from the specific insecure-browser message on a provider origin (NEVER generic
//    "Couldn't sign you in" or generic `blocked`). `password_rejected` and `locked` checked BEFORE `browser_refused`.
//    `nextActionForStep` preserves `.say` AND `.instruction` from bridge/kernel stops. A relying-site code input
//    (`site_second_step` + `enter_code` or `hasCodeInput`) asks for the CODE, never a phone tap!
//  - T12: `login.windows.net` included in `PROVIDER_SIGNIN_HOSTS`.
//  - F5: `providerPageRefusal` refuses typing ops on provider sign-in pages in the SESSION lane.

export const SIGNIN_STEPS = Object.freeze([
  'provider_button_not_found',
  'entry_not_recoverable',
  'account_not_signed_in',
  'account_chooser',
  'consent_more_than_sign_in',
  'mfa',
  'sign_in_method',
  'site_second_step',
  'browser_refused',
  'password_rejected',
  'locked',
  'site_did_not_accept',
  'site_sign_in_pending',
  'unrecognised_page',
]);

export const BASIC_CONSENT = 'consent';
const NAMED = new Set([...SIGNIN_STEPS, BASIC_CONSENT]);

const BROWSER_REFUSED = /this browser or app may not be secure|browser (?:is |may be )?not secure|doesn'?t meet (?:the )?security (?:requirements|standards)|not (?:a )?secure browser|use a (?:different|supported) browser|unsupported browser/iu;
const PASSWORD_REJECTED = /wrong password|incorrect password|invalid password|not the right password|the password you entered is incorrect|invalid credentials/iu;
const ACCOUNT_MISSING = /couldn'?t find your (?:google|microsoft|github) account|find your (?:google|microsoft|github) account|enter a valid (?:email|address|username)|no account (?:was )?found/iu;
const ACCOUNT_LOCKED = /account (?:is |has been |was )?(?:temporarily )?(?:locked|disabled|suspended)|unusual activity|too many (?:attempts|failed|tries)|sign-?in (?:is |has been )?blocked/iu;
const CHOOSER = /choose an account|choose your account|select an account|pick an account|use another account|signed out of your accounts/iu;
const CONSENT_PAGE = /wants (?:to )?access (?:to )?your (?:google|microsoft|github) account|wants access to|would like to access|sign in to .{2,80}? with (?:google|microsoft|github)|by continuing,?\s+(?:google|microsoft|github) will share|grant access|allow access|authorize\b/iu;
const IDENTIFIER = /email or phone|email or phone number|sign in(?: to your account)? with your (?:google|microsoft) (?:email|account)|enter your (?:email|password)|type your (?:email|password)|one account (?:is )?all of google/iu;
const SITE_REJECTED = /(?:sign[ -]?in|authentication|login) (?:was |has been )?cancell?ed|\b(?:signed|logged) out\b|couldn'?t (?:log|sign) you in|sign[ -]?in failed|unable to (?:sign|log) you in|authentication failed|login failed|we couldn'?t verify your account|not (?:signed|logged) in/iu;
const MFA_KINDS = new Set(['approve_on_device', 'number_match', 'enter_code']);
// A method chooser ("Choose how you want to sign in"): the person picks a factor; no prompt was sent yet.
const METHOD_CHOICE = /choose how you want to sign in|choose (?:a |your )?(?:verification|sign.in) method|select (?:a |your )?verification (?:method|option)/iu;
const DECISIVE = new Set(['account_not_signed_in', 'account_chooser', 'browser_refused', 'password_rejected', 'locked', 'site_did_not_accept', 'account_mismatch']);

// F6 (owner's rule): mask every email address in any logged title or heading.
export const maskAddress = value => typeof value === 'string'
  ? value.replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/giu, '<email>')
  : value;

export function pathShape(pathname) {
  if (typeof pathname !== 'string' || !pathname) return null;
  const clean = pathname.split('?')[0].split('#')[0];
  return clean.split('/').map(segment => {
    if (segment === '') return '';
    if (/^\d+$/u.test(segment)) return ':n';
    if (segment.length >= 16 || (/[0-9].*[a-z]|[a-z].*[0-9]/iu.test(segment) && segment.length >= 8)) return ':typed';
    return ':w';
  }).join('/');
}

const PROVIDER_SIGNIN_HOSTS = new Set([
  'accounts.google.com',
  'login.live.com',
  'login.microsoftonline.com',
  'login.windows.net',
  'account.live.com',
  'appleid.apple.com',
  'idmsa.apple.com',
]);

export const TYPING_OPS = Object.freeze(new Set([
  'fill', 'type', 'brokerPrivateFill', 'brokerFill', 'brokerPersonalFill', 'brokerPrivatePaste',
]));

export function isProviderSigninPage({ origin = null, path = null, providerOrigins = null } = {}) {
  if (!origin) return false;
  if (Array.isArray(providerOrigins) && providerOrigins.includes(origin)) return true;
  let host;
  try { host = new URL(origin).hostname.toLowerCase(); } catch { return false; }
  if (host === 'github.com') return /^\/(?:login|session|login\/oauth\/authorize)(?:\/|$)/iu.test(String(path ?? '').split('?')[0]);
  return PROVIDER_SIGNIN_HOSTS.has(host);
}

// Gate (5) ONE shared consent decision used by signin-surface, signin-action, AND signin-step!
// 1. Masks email addresses first so `alice@gmail.com` NEVER triggers `gmail` as an extra permission!
// 2. Checks explicit extra scope words (including date of birth / birthday / phone / address / gender / drive / docs /
//    sheets / slides / calendar / contacts / gmail / mail / mailbox / youtube / photos / maps / tasks / keep / files /
//    repositories / repos / issues / gists / workspaces / organizations / billing / messages / followers / profile edit).
// 3. Extracts structured scope items when provided (`listItems` from `<li>` / scope list) OR from the "share your ..."
//    clause in the text; EVERY item in the readable scope list MUST be a basic-profile item (name, email address,
//    profile picture / photo). Anything unrecognized or missing -> NOT basic!
const EXTRA_SCOPE_WORD = /\b(?:drive|docs|sheets|slides|calendar|contacts|gmail|mailbox|mail|youtube|photos|maps|tasks|keep|files|repositories|repos|issues|gists|workspaces|organizations|billing|messages|date of birth|birthday|birthdate|phone number|mobile number|street address|home address|physical address|location|gender|age range|payment|credit card|followers|following|ssh keys|gpg keys|webhooks|admin|write|delete|modify|send email)\b/giu;
// The Advisor's answer (GOOGLESTALL-ADVISOR-ANSWER.md, 'Not taken'): automatic consent is for name, email address and
// profile picture ONLY. Anything else in the readable list (language preference, basic profile, openid, date of birth,
// phone...) asks in chat.
const BASIC_ITEM_PHRASE = /^(?:your\s+)?(?:full\s+|display\s+|public\s+)?(?:name|email(?:\s+address)?|e-mail(?:\s+address)?|primary\s+email(?:\s+address)?|profile\s+(?:picture|photo|image)|avatar)$/iu;
// Parse the whole readable request, not just the first recognized clause. Unknown text is never discarded because
// a structured list or a basic share sentence was found elsewhere on the page.
const SHARE_STATEMENT = /^(?:(?:to continue(?: as <email>)?|by continuing),\s*)?(?:(?:google|microsoft|github|it)\s+)?(?:will\s+(?:also\s+)?share|(?:also\s+)?share)\s+(?:your\s+)?(.+?)(?:\s+with\s+(.+))?$/iu;
const APP_LABEL = /^(?:[\p{L}\p{N}_'’&-]+|\p{Lu}[\p{L}\p{N}_'’&-]*(?: \p{Lu}[\p{L}\p{N}_'’&-]*)+)$/u;
const CONSENT_CHROME = /^(?:continue|allow|accept|cancel|deny|confirm|next|back|learn more|privacy|terms|privacy policy|terms of service|<email>|google|microsoft|github)$/iu;

export function classifyConsentText(text = '', listItems = null) {
  const t = maskAddress(typeof text === 'string' ? text.normalize('NFKC') : '');
  const combined = Array.isArray(listItems) ? `${t}\n${maskAddress(listItems.join('\n'))}` : t;
  const extras = [...new Set((combined.match(EXTRA_SCOPE_WORD) ?? []).map(w => w.toLowerCase()))];
  if (extras.length > 0) return Object.freeze({ kind: 'extra', items: Object.freeze(extras) });

  const rawItems = [], uncovered = [];
  const addItems = value => {
    for (const item of value.split(/,\s*(?:and\s+)?|\s+and\s+/iu)) {
      const cleaned = item.trim().replace(/^your\s+/iu, '').replace(/[.;,]+$/u, '');
      if (cleaned) rawItems.push(cleaned);
    }
  };
  for (const item of Array.isArray(listItems) ? listItems : []) {
    addItems(maskAddress(String(item ?? '').normalize('NFKC')));
  }
  for (const part of t.split(/\r?\n|[.!?](?=\s|$)/u)) {
    const line = part.trim();
    if (!line || CONSENT_CHROME.test(line)) continue;
    const heading = line.match(/^sign in to (.+) with (?:google|microsoft|github)$/iu)
      ?? line.match(/^(.+) wants (?:to )?access (?:to )?your (?:google|microsoft|github) account$/iu);
    if (heading && APP_LABEL.test(heading[1])) continue;
    const share = line.match(SHARE_STATEMENT);
    if (share && (!share[2] || APP_LABEL.test(share[2]))) {
      addItems(share[1]);
    } else if (line.split(/,\s*(?:and\s+)?|\s+and\s+/iu).every(item => BASIC_ITEM_PHRASE.test(item.trim()))) {
      addItems(line);
    } else {
      uncovered.push(line);
    }
  }
  const nonBasic = [...rawItems.filter(item => !BASIC_ITEM_PHRASE.test(item)), ...uncovered];
  if (nonBasic.length > 0 && rawItems.length > 0) {
    return Object.freeze({ kind: 'extra', items: Object.freeze(nonBasic.slice(0, 6)) });
  }
  if (rawItems.length === 0) return Object.freeze({ kind: 'unreadable', items: Object.freeze([]) });
  return Object.freeze({ kind: 'basic', items: Object.freeze(rawItems) });
}

/**
 * Classify a stop into a named step (Part 4, T11, T17, F6). NEVER returns `'unclassified'`.
 */
export function signInStep({
  origin = null,
  path = null,
  text = '',
  humanStepKind = null,
  surfaceKind = null,
  surfaceReason = null,
  providerOrigins = null,
  relyingOrigin = null,
  consentItems = null,
} = {}) {
  const t = typeof text === 'string' ? text : '';
  const onProvider = isProviderSigninPage({ origin, path, providerOrigins });
  const onRelying = Boolean(relyingOrigin && origin === relyingOrigin && !onProvider);

  const pick = (kind, extra = {}) => Object.freeze({
    kind,
    needsPerson: kind !== BASIC_CONSENT,
    ...extra,
    loggable: Object.freeze({ step: kind, origin: origin ?? null, path: pathShape(path) }),
  });

  // A sign-in METHOD chooser is its own named step, on the relying site and on the provider alike (no prompt was sent:
  // nothing to approve, tap or read back yet — the person's choice of factor is the step).
  // A decisive negative read from the page (a wrong account, a rejected password, a locked or refused account) wins
  // over the chooser wording; "provider button not found" / "entry not recoverable" do not (the chooser IS the entry's step).
  if (surfaceReason === 'sign_in_method' || (!DECISIVE.has(surfaceReason)
    && (surfaceKind == null || surfaceKind === 'unknown' || surfaceKind === 'challenge') && METHOD_CHOICE.test(t))) {
    return pick('sign_in_method');
  }

  if (onRelying && surfaceReason !== 'account_mismatch' && SITE_REJECTED.test(t)) return pick('site_did_not_accept');

  // Explicit upstream reasons (never trusting generic 'browser_refused' without checking the specific provider message!).
  if (NAMED.has(surfaceReason) && surfaceReason !== 'unrecognised_page' && surfaceReason !== 'browser_refused') {
    return pick(surfaceReason);
  }
  // T17: MFA/challenge on the RELYING site is `site_second_step`; on provider is `mfa`.
  if (MFA_KINDS.has(humanStepKind) || surfaceKind === 'challenge') {
    return pick(onRelying ? 'site_second_step' : 'mfa');
  }

  // Gate (7) / T11: provider-specific refusals checked ONLY on provider origin and ONLY on specific messages!
  // Wrong password and lockout checked BEFORE browser_refused; generic "Couldn't sign you in" without an insecure
  // browser message does NOT earn `browser_refused`!
  if (onProvider) {
    if (PASSWORD_REJECTED.test(t)) return pick('password_rejected');
    if (ACCOUNT_LOCKED.test(t)) return pick('locked');
    if (BROWSER_REFUSED.test(t)) return pick('browser_refused');
    if (ACCOUNT_MISSING.test(t)) return pick('account_not_signed_in');
  }

  if (surfaceKind === 'consent' || (onProvider && CONSENT_PAGE.test(t) && !IDENTIFIER.test(t))) {
    const consent = classifyConsentText(t, consentItems);
    return consent.kind === 'basic'
      ? pick(BASIC_CONSENT, { consent })
      : pick('consent_more_than_sign_in', { consent });
  }
  if (surfaceKind === 'decision') {
    return pick('consent_more_than_sign_in', { consent: classifyConsentText(t, consentItems) });
  }

  if (onProvider) {
    if (CHOOSER.test(t) || /\/(?:picker|choose|select-account|accountchooser)(?:\/|$)/iu.test(path ?? '')) {
      return pick('account_chooser');
    }
    if (IDENTIFIER.test(t) || /\/signin\/identifier|\/v3\/signin\//iu.test(path ?? '')) {
      return pick('account_not_signed_in');
    }
  }

  if (onRelying && SITE_REJECTED.test(t)) {
    return pick('site_did_not_accept');
  }

  return pick('unrecognised_page');
}

/**
 * Gate (7) / T13 + Owner's 11:45Z rule: exact `next` guidance matching the step.
 *  - Code (provider OR relying site!) -> ask person for the code and paste it (NO window handover, NEVER tap advice!).
 *  - Phone tap (provider OR relying site) -> ask person to tap (NO window handover).
 *  - Extra / unreadable consent -> ask person in chat, naming site and items if readable (NO window handover).
 */
export function nextActionForStep({
  stepKind,
  identityId,
  challengeId = null,
  humanStep = null,
  hasCodeInput = false,
  consent = null,
  relyingSite = null,
  requestId = null,
} = {}) {
  const idStr = JSON.stringify(identityId ?? '');
  const reqPart = requestId ? `,"requestId":${JSON.stringify(requestId)}` : '';
  const stepH = humanStep?.kind ?? null;
  const isCode = stepH === 'enter_code' || hasCodeInput === true;

  if ((stepKind === 'mfa' || stepKind === 'site_second_step') && isCode) {
    const who = stepKind === 'site_second_step' ? 'the site' : 'the provider';
    if (typeof challengeId === 'string') {
      return {
        op: 'identityRespondChallenge',
        identityId,
        challengeId,
        instruction: `Ask the person for the verification code from ${who} and submit it with {"op":"identityRespondChallenge","identityId":${idStr},"challengeId":${JSON.stringify(challengeId)},"code":"<digits>"}, then resume {"op":"signIn","identityId":${idStr}${reqPart}}.`,
      };
    }
    return {
      op: 'fill',
      identityId,
      instruction: `Ask the person for the verification code from ${who}, fill the code box in this account profile (identityId:${idStr}) and submit it, then resume {"op":"signIn","identityId":${idStr}${reqPart}}.`,
    };
  }
  if (stepKind === 'sign_in_method') {
    // The page asks HOW to verify: the person's choice (their factor, their device). No prompt was sent, so there is
    // nothing to approve, tap or read back. The choice is made in chat; the pick happens in this account profile.
    const who = relyingSite ? 'The site' : 'The provider';
    return {
      op: 'signIn',
      identityId,
      ...(requestId ? { requestId } : {}),
      instruction: `${who} asks how to verify (a choice of methods: for example an authenticator app, a text message or a passkey). Ask the person in chat which method to use, pick that method in this account profile (identityId:${idStr}), answer what follows from their choice, then resume {"op":"signIn","identityId":${idStr}${reqPart}}.`,
    };
  }
  if (stepKind === 'site_second_step') {
    return {
      op: 'signIn',
      identityId,
      ...(requestId ? { requestId } : {}),
      instruction: `Ask the person to approve the relying site's second-step prompt (e.g. tap in its app; this happens in the account's own profile so the device cookie is kept), then resume {"op":"signIn","identityId":${idStr}${reqPart}}.`,
    };
  }
  if (stepKind === 'mfa') {
    const numNote = humanStep?.number ? ` (matching number ${humanStep.number})` : '';
    return {
      op: 'signIn',
      identityId,
      ...(requestId ? { requestId } : {}),
      instruction: `Ask the person to approve the provider sign-in prompt on their device${numNote}, then resume {"op":"signIn","identityId":${idStr}${reqPart}}.`,
    };
  }
  if (stepKind === 'consent_more_than_sign_in') {
    const siteLabel = relyingSite || 'this site';
    const itemsText = Array.isArray(consent?.items) && consent.items.length > 0
      ? consent.items.join(', ')
      : 'permissions whose list could not be read cleanly';
    return {
      op: 'clickPhrase',
      identityId,
      instruction: `${siteLabel} asks for more than basic sign-in (${itemsText}). Ask the person in chat whether to allow or deny it, then click their chosen button in this profile (no window handover needed).`,
    };
  }
  if (stepKind === 'password_rejected') {
    return {
      op: 'signIn',
      identityId,
      instruction: 'The provider rejected the password. Ask the person for the current password (or update the vault login) before retrying signIn.',
    };
  }
  if (stepKind === 'browser_refused') {
    return {
      op: 'handoff',
      identityId,
      instruction: 'The provider reported that this browser may not be secure (browser_refused). Tell the person plainly; retrying in the same browser will not help.',
    };
  }
  if (stepKind === 'locked') {
    return {
      op: 'handoff',
      identityId,
      instruction: 'The provider reported the account is locked or temporarily blocked. Tell the person; do not retry.',
    };
  }
  if (stepKind === 'submit_disabled') {
    // A look the caller asked for (submit: false) with no live sign-in behind it: nothing was submitted and nothing
    // stands. It is not an unrecognised page, so it never gets the Take-control guidance.
    return {
      op: 'signIn',
      identityId,
      ...(requestId ? { requestId } : {}),
      instruction: 'Nothing was submitted (submit: false): this was a look only, and no sign-in step stands. To sign in, call signIn again for this account without submit:false.',
    };
  }
  if (stepKind === 'provider_button_not_found' || stepKind === 'entry_not_recoverable') {
    return {
      op: 'describe',
      identityId,
      instruction: `The relying site's provider sign-in control could not be reached (${stepKind}). Navigate to the site's sign-in page or describe it before retrying.`,
    };
  }
  if (stepKind === 'site_sign_in_pending') {
    return {
      op: 'signIn', identityId, ...(requestId ? { requestId } : {}),
      instruction: 'The relying site has not shown positive signed-in evidence yet. Reinspect this same sign-in before deciding whether it finished; do not restart or press the provider button again.',
    };
  }
  if (stepKind === 'site_did_not_accept') {
    return {
      op: 'describe',
      identityId,
      instruction: 'The provider flow returned, but the relying site did not accept the sign-in (still signed out). Describe the page or tell the person.',
    };
  }
  if (stepKind === 'account_chooser') {
    return {
      op: 'handoff',
      identityId,
      instruction: 'The provider account chooser did not list the selected account. Ask the person to choose or add the account via Take control, then resume.',
    };
  }
  if (stepKind === 'account_not_signed_in') {
    return {
      op: 'handoff',
      identityId,
      instruction: 'This account is not signed in on the provider yet and has no eligible stored password. Ask the person to sign in once (or provide the password), then resume.',
    };
  }
  return {
    op: 'handoff',
    identityId,
    instruction: 'Unrecognised sign-in page (details logged locally with emails masked). Hand control to the person via Take control (or describe) to finish this step.',
  };
}

/** Extract readable next text from either string, `{ instruction }`, or `{ say }` (Gate 7). */
export function nextTextOf(nextValue) {
  if (typeof nextValue === 'string' && nextValue.trim()) return nextValue;
  if (nextValue && typeof nextValue === 'object') {
    if (typeof nextValue.instruction === 'string' && nextValue.instruction.trim()) return nextValue.instruction;
    if (typeof nextValue.say === 'string' && nextValue.say.trim()) return nextValue.say;
  }
  return null;
}

export const SESSION_LANE_PROVIDER_PAGE_CODE = 'provider_page_use_sign_in';

export function providerPageRefusal({ lane = null, op = null, origin = null, path = null, providerOrigins = null } = {}) {
  if (lane !== 'session' || !TYPING_OPS.has(op) || !isProviderSigninPage({ origin, path, providerOrigins })) return null;
  return Object.freeze({
    ok: false,
    code: SESSION_LANE_PROVIDER_PAGE_CODE,
    error: 'Nothing was typed. No op types a provider login or password into the session browser on the provider\'s own sign-in page: a sign-in made there is a new device every time, which is what keeps asking for the phone.',
    next: 'Call {"op":"signIn"} for this site. It uses the account lane, asks the person for any 2FA code or phone tap, and keeps the session remembered. Do not retry this fill.',
  });
}
