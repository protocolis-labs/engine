// Human-interface choices and display rows. Persistence and validation stay in apc-settings.mjs.
import { WINDOW_GROW_DEFAULT } from './pure/window-grow.mjs';
import { ENTRY_HINTS_DEFAULTS } from './pure/entry-hints.mjs';
import { gearSettle } from './pure/gearbox.mjs';
import { resolveSettleWaits } from './apc-settings.mjs';
import { challengePolicy } from './pure/challenge-view.mjs';
import { TYPESAFE_SYSTEM_ONE_URL, OPENROUTER_SYSTEM_ONE_URL, APC_CLOUD_URL, OAUTH_DEFAULT_PROVIDERS, oauthPreference } from './pure/apc-settings-schema.mjs';
import { maskAccountLabel } from './pure/sign-in-accounts.mjs';
// The warm-session idle limit the Engine section offers. `null` means the
// session stays until the agent closes it.
export const IDLE_CHOICES = Object.freeze([
  { id: 'never', label: 'Never — stay until the agent closes the session', ms: null },
  { id: 'm5', label: '5 minutes', ms: 5 * 60_000 },
  { id: 'm15', label: '15 minutes', ms: 15 * 60_000 },
  { id: 'h1', label: '1 hour', ms: 60 * 60_000 },
  { id: 'h6', label: '6 hours', ms: 6 * 60 * 60_000 }, // TIGHTEN20 B
]);
export const TRANSFER_MODE_CHOICES = Object.freeze([
  { id: 'approval', label: 'Approval + sobriety', mode: 'approval' },
  { id: 'sobriety', label: 'Sobriety test', mode: 'sobriety' },
  { id: 'pin', label: 'Relay PIN', mode: 'pin' },
  { id: 'off', label: 'Off', mode: 'off' },
]);
// AGENTPAYS01431 (the owner, 4 Dec 2026: "one simple lever ... Either it can fill the card and pay without me having to
// do anything, or I do the relay once ... by default, I don't want to do the relay."): two choices, the agent pays by
// default. Older saved values (legacy, remember, pin) still load and are shown by their own words until changed.
const PAYMENT_CHOICES = Object.freeze([
  ['off', 'The agent pays without asking (default)'],
  ['ask', 'Ask me once per purchase (one Relay approval)'],
]);
const OLDER_PAYMENT_WORDS = Object.freeze({ legacy: 'Existing transfer rules (older setting)',
  remember: 'PIN once per site and wallet item (older setting)', pin: 'PIN every time (older setting)' });
// WARM RECORDING (release A): `always` is shown as "Automatic (experimental)"; the default stays "On request".
export const REPLAY_CHOICES = Object.freeze([
  ['off', 'Off'], ['on-request', 'On request'], ['always', 'Automatic (experimental)'],
]);
// The setting's own text, said in the screens, the reference and the agent-settings text alike (brief section 2 and
// R12's two limits, R17).
export const REPLAY_AUTOMATIC_TEXT = 'Automatic (experimental): every finished task on this machine is recorded, your own agent\'s included, '
  + 'and a record that tasks ran on these sites is kept on this machine. On a repeat of the exact same task from the same start page, the engine\'s own drive may repeat the recorded opening by itself. Nothing else is replayed automatically. '
  + 'A visit is recorded when it ends with finish. A caller that states no task and corrects itself by navigating away keeps the first recording; '
  + 'one task with several jobs keeps only the last. Use one caller per session label: without leases two agents on one label are mixed into one recording.';
export const SOBRIETY_CHOICES = Object.freeze([
  { key: 'sobrietyPolicy', title: 'Sobriety policy', choices: [
    ['model', 'Model review every transfer'], ['tiered', 'Tiered rules + escalation'], ['human', 'Human relay only'],
  ] },
  { key: 'sobrietyEscalation', title: 'Tiered escalation', choices: [
    ['model', 'Model reviewer chain'], ['human', 'Human relay'], ['model-or-human', 'Model, then human on unavailability'], ['none', 'None — refuse risky transfers'],
  ] },
]);
// A settings-only row model: no vault or reviewer is opened by the UI.
function sobrietySettingRows(broker = {}) {
  return SOBRIETY_CHOICES.map(({ key, title, choices }) => {
    const current = broker[key] ?? choices[0][0];
    const index = Math.max(0, choices.findIndex(([value]) => value === current));
    return { id: key, kind: 'sobriety-setting', setting: key,
      label: `${title}: ${choices[index][1]}`, next: choices[(index + 1) % choices.length][0] };
  });
}
export function idleLimitLabel(ms) {
  if (ms === null || ms === undefined) return 'Never';
  const known = IDLE_CHOICES.find(choice => choice.ms === ms);
  if (known) return known.label.replace(/ —.*$/u, '');
  const minutes = ms / 60_000;
  const rounded = Number.isInteger(minutes) ? minutes : Math.round(minutes * 10) / 10;
  return `${rounded} minute${rounded === 1 ? '' : 's'}`;
}

export const PERSON_CHOICES = Object.freeze({
  challenge: ['off', 'chat', 'request-open', 'auto-open'],
  signIn: ['agent', 'window'],
  handoff: ['off', 'local'],
  taskDone: ['full', 'fixes', 'names'],
  // ACCTEVAL (23 Oct 2026): eval on an account's signed-in page; absent means on.
  accountLaneEval: ['on', 'off'],
  // CAPTCHASOLVER (19 Nov 2026): the engine solves complex verification
  // challenges itself; absent means off.
  challengeAutoSolve: ['on', 'off'],
});

export function verificationSummary(policy) {
  if (!policy.enabled) return 'Off';
  return policy.methods.map(method => method === 'chat' ? 'Chat' : 'Window').join(' → ');
}

// COOKIES (owner, 15 Nov 2026): the cookie-banner policy, one word of its own (engine.cookieBanners), the same in both interfaces.
export const COOKIE_BANNER_CHOICES = Object.freeze([['agent', 'Leave to the agent'], ['accept', 'Accept all'], ['reject', 'Reject all']]);
export function cookieBannersRow(settings) {
  const chosen = settings?.engine?.cookieBanners ?? null;
  const mode = COOKIE_BANNER_CHOICES.some(([id]) => id === chosen) ? chosen : 'agent';
  const label = COOKIE_BANNER_CHOICES.find(([id]) => id === mode)[1];
  return { id: 'cookie-banners', group: 'Person and consent', kind: 'choice', setting: 'cookieBanners', key: 'engine.cookieBanners',
    label: 'Cookie banners', current: mode, effective: mode, chosen, defaultChoice: 'agent', choices: COOKIE_BANNER_CHOICES,
    value: `${label}${chosen === null ? ' (default)' : ''}`,
    explanation: 'What APC does by itself with a cookie-consent banner. Leave to the agent: nothing, the agent or you decide. Accept all, or Reject all (a site keeps only the cookies it needs to work): APC answers a recognized consent banner when a page opens (about half a second, once a site remembers it) and when one covers what the agent is about to press, and never touches any other dialog. Applies from the next command; an agent may change it.' };
}

// BROWSERFILL (owner, 15 Nov 2026): who fills a released card on Chromium (engine.cardFill), the same in both interfaces.
// OUTOFBOX (owner, 30 Nov 2026): unset means 'auto', the browser's own autofill where it can, else the broker's fill.
export const CARD_FILL_CHOICES = Object.freeze([['engine', 'The broker'], ['auto', 'The browser, else the broker'], ['browser', 'The browser only']]);
export function cardFillRow(settings) {
  const chosen = settings?.engine?.cardFill ?? null;
  const mode = CARD_FILL_CHOICES.some(([id]) => id === chosen) ? chosen : 'auto';
  const label = CARD_FILL_CHOICES.find(([id]) => id === mode)[1];
  return { id: 'card-fill', group: 'Secret transfers', kind: 'choice', setting: 'cardFill', key: 'engine.cardFill',
    label: 'Card filling', current: mode, effective: mode, chosen, defaultChoice: 'auto', choices: CARD_FILL_CHOICES,
    value: `${label}${chosen === null ? ' (default)' : ''}`,
    explanation: 'Who types a released card into the page. The broker: its own fill. The browser: the browser\'s own autofill reads the form (which box is which, one or two expiry boxes, lists) and fills the boxes the broker approved; the browser saves nothing, and the broker still approves and releases every value. The browser path works on Chromium; elsewhere, and under "The browser, else the broker" whenever the browser cannot fill or confirm a box, the broker fills it. A saved address is filled the same way, by the browser where it can and otherwise by the broker (also under "The browser only", which holds for cards); under "The broker" the browser is not used for either. Applies from the next fill; an agent may change it.' };
}

// ADDRESSSAVE (owner, 16 Nov 2026): what the broker does with an address the agent typed into a form that submitted, one word
// of the broker section (broker.addressSave), the same in both interfaces; an agent may change it.
export const ADDRESS_SAVE_CHOICES = Object.freeze([['auto', 'Save automatically'], ['ask', 'Ask me first'], ['off', 'Don\'t save']]);
// AGENTPAYS01431: the one site switch for payments, off by default (the owner: "by default, I shouldn't be getting blocked
// anywhere"). A person's setting; it cycles like the address-saving word.
export const PAYMENT_SITE_CHECK_CHOICES = Object.freeze([['off', 'Off: the agent pays on any site (default)'],
  ['on', 'Refuse a payment on a lookalike, international or redirecting site']]);
export function paymentSiteCheckRow(settings) {
  const chosen = settings?.broker?.paymentSiteCheck ?? null;
  const mode = chosen === 'on' ? 'on' : 'off';
  return { id: 'payment-site-check', group: 'Secret transfers', kind: 'choice', broker: true, setting: 'paymentSiteCheck', key: 'broker.paymentSiteCheck',
    label: 'Payment site check', current: mode, effective: mode, chosen, defaultChoice: 'off', choices: PAYMENT_SITE_CHECK_CHOICES,
    value: PAYMENT_SITE_CHECK_CHOICES.find(([id]) => id === mode)[1],
    explanation: 'Off (default): your agent pays on any site you send it to. On: a payment is refused, never asked about, on a site whose name imitates another, an international-letter domain, an insecure form, or a form or frame that would send the card to a different site than the page shows.' };
}
export function addressSaveRow(settings) {
  const chosen = settings?.broker?.addressSave ?? null;
  const mode = ADDRESS_SAVE_CHOICES.some(([id]) => id === chosen) ? chosen : 'auto';
  const label = ADDRESS_SAVE_CHOICES.find(([id]) => id === mode)[1];
  return { id: 'address-save', group: 'Secret transfers', kind: 'choice', broker: true, setting: 'addressSave', key: 'broker.addressSave',
    label: 'Address saving', current: mode, effective: mode, chosen, defaultChoice: 'auto', choices: ADDRESS_SAVE_CHOICES,
    value: `${label}${chosen === null ? ' (default)' : ''}`,
    explanation: 'When the agent types an address, an email or a phone number into a form and that form submits, the broker saves it into your vault (under Profiles), never into the browser. Save automatically: saved at once. Ask me first: saved as a pending row you accept (or delete) in the Broker. Don\'t save: nothing is kept. A card\'s or a bank account\'s details are never saved this way. A duplicate is not saved twice. Applies from the next command; an agent may change it.' };
}

// PASSKEYCAPTURE0108 (owner, 28 Nov 2026): whether the broker adds its own passkey when a site offers one (broker.passkeyCapture).
// OUTOFBOX (owner, 30 Nov 2026): unset means 'automatic'.
export const PASSKEY_CAPTURE_CHOICES = Object.freeze([['on-request', 'When an agent asks'], ['automatic', 'Automatically']]);
export function passkeyCaptureRow(settings) {
  const chosen = settings?.broker?.passkeyCapture ?? null;
  const mode = PASSKEY_CAPTURE_CHOICES.some(([id]) => id === chosen) ? chosen : 'automatic';
  const label = PASSKEY_CAPTURE_CHOICES.find(([id]) => id === mode)[1];
  return { id: 'passkey-capture', group: 'Secret transfers', kind: 'choice', broker: true, setting: 'passkeyCapture', key: 'broker.passkeyCapture',
    label: 'Passkey capture', current: mode, effective: mode, chosen, defaultChoice: 'automatic', choices: PASSKEY_CAPTURE_CHOICES,
    value: `${label}${chosen === null ? ' (default)' : ''}`,
    explanation: 'When a site offers to add a passkey right after the broker signed you in there from a saved login, the broker can make a passkey of its own for that login and keep it, signed, in that entry of your vault, so later sign-ins there need no code or phone. Automatically: it gets ready for the site\'s own "add a passkey" step by itself (the agent still presses the site\'s button). When an agent asks: only when an agent asks for it. Who must approve a new passkey is the secret-transfer setting\'s, unchanged. Each addition is listed in the session activity, with how to undo it. Applies from the next command; an agent may change it.' };
}

export const FAST_MODE_CHOICES = Object.freeze([['standard', 'Standard'], ['fast', 'Fast'], ['ultrafast', 'Ultrafast']]);
// ADAPTIVE30 (31 Oct 2026): how replies are sized (engine.replies). A segmented choice; "(default)" marks Full only while
// the person has chosen nothing, and an explicit choice shows as itself.
export const REPLIES_CHOICES = Object.freeze([['full', 'Full'], ['adaptive', 'Adaptive']]);
export function repliesRow(settings, { env = process.env } = {}) {
  const chosen = settings?.engine?.replies ?? null;
  const override = ['full', 'adaptive'].includes(env.APC_REPLIES) ? env.APC_REPLIES : null;
  const mode = override ?? chosen ?? 'full';
  return { id: 'replies', group: 'Pace and replies', kind: 'choice', setting: 'replies', key: 'engine.replies', label: 'Replies',
    current: mode, effective: mode, chosen, enabled: override === null, defaultChoice: 'full', choices: REPLIES_CHOICES,
    value: override ? REPLIES_CHOICES.find(([id]) => id === mode)[1] : chosen === null ? 'Full (default)' : REPLIES_CHOICES.find(([id]) => id === mode)[1],
    note: override ? 'Controlled by APC_REPLIES; remove the environment override to change this setting.' : null,
    explanation: 'Full: every reply as the page gives it. Adaptive: on a heavy page a read gives the top of the page and a long list its first rows, each with the one command that reads the rest, and an eval\'s long data runs are elided; light pages are unchanged.' + (override ? '' : ' Applies from the next command.') };
}
export const SETTLE_CHOICES = Object.freeze([['auto', 'Auto'], ['on', 'On'], ['off', 'Off']]);
export const ON_OFF_CHOICES = Object.freeze([['on', 'On'], ['off', 'Off']]);
export const KEEP_AWAKE_CHOICES = Object.freeze([['off', 'Off'], ['1h', '1 hour'], ['4h', '4 hours'], ['until-closed', 'Until closed']]);
export function keepAwakeRow(settings) {
  const chosen = settings?.engine?.keepAwake ?? null;
  const current = KEEP_AWAKE_CHOICES.some(([id]) => id === chosen) ? chosen : 'off';
  return { id: 'keep-awake', kind: 'choice', setting: 'keepAwake', key: 'engine.keepAwake', label: 'Keep signed-in sessions awake', current, effective: current,
    chosen, defaultChoice: 'off', choices: KEEP_AWAKE_CHOICES, value: KEEP_AWAKE_CHOICES.find(([id]) => id === current)[1] + (chosen === null ? ' (default)' : ''),
    explanation: 'Some sites sign you out when nothing happens for a while. While a signed-in session is open and nobody is using it, APC stays in touch with its site every few minutes. 1 hour or 4 hours: that long after its last use. Until closed: until the session is closed; "Close idle sessions after" then leaves it open. It cannot get around a site\'s fixed time limit.' };
}
/** What a person types for the exceptions ("bank.com, https://www.shop.com/login") as the sites it names; an address that is none is refused by the settings. */
export function keepAwakeSites(text) {
  return [...new Set(`${text ?? ''}`.split(/[\s,;]+/u).filter(Boolean).map(word => { try { const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//iu.test(word) ? word : `https://${word.replace(/^\*\./u, '')}`); return /[.:]|^localhost$/u.test(url.hostname) && !url.hostname.includes('*') ? url.origin : word; } catch { return word; } }))];
}
export function keepAwakeExceptRow(settings) {
  const origins = Array.isArray(settings?.engine?.keepAwakeExcept) ? settings.engine.keepAwakeExcept : [];
  return { id: 'keep-awake-except', kind: 'keep-awake-except', setting: 'keepAwakeExcept', key: 'engine.keepAwakeExcept', label: 'Except on these sites', current: origins,
    value: origins.length ? origins.join(', ') : 'None',
    explanation: 'Sites where a sign-in is never kept awake, such as your bank: their addresses, separated by commas, for example https://www.bank.com. Add sites that allow only one open page at a time, too.' };
}
// WINDOWGROW (16 Nov 2026): the elastic window (src/pure/window-grow.spec.md).
export const WINDOW_GROW_CHOICES = Object.freeze([['off', 'Off'], ['run', 'Run'], ['all', 'All']]);
export const HOST_GRAPHICS_CHOICES = Object.freeze([['on', 'On'], ['fake', 'Fake graphics'], ['off', 'Off']]);
// WEBRTCPREF (17 Nov 2026): the WebRTC address policy (engine.browser.webrtcPolicy), proxied by default.
export const WEBRTC_POLICY_CHOICES = Object.freeze([['proxied', 'When proxied'], ['all', 'Always'], ['off', 'Off']]);
export function cloudKeyBindingRow(cloud) {
  // Empty choices keep older viewers on a single fixed display option, rather than their free-text fallback.
  return { id: 'cloud-key-origin', group: 'APC engine', kind: 'readonly', key: 'engine.apcCloud.boundOrigin',
    label: 'Key saved for', current: cloud.boundOrigin ?? null, choices: [],
    value: cloud.boundOrigin ?? (cloud.keySet ? 'Not bound — enter the APC Cloud key again' : 'No key saved'),
    explanation: 'The saved key is sent only to this origin. After changing the server address, enter the APC Cloud key again in Engine settings for the new address.' };
}
export function proxyRows(settings, { proxyAuthSet = false } = {}) {
  const proxy = settings?.engine?.proxy ?? {}, server = proxy.server ?? null;
  const current = server && proxy.enabled !== 'off' ? 'on' : 'off';
  return [
    { id: 'proxy-server', group: 'Proxy', kind: 'text', setting: 'proxy', field: 'server', key: 'engine.proxy.server', label: 'Proxy server',
      current: server, value: server ?? 'Not set', explanation: 'HTTP, HTTPS or SOCKS5 host:port, optionally with a scheme. Applies to the next session start.' },
    { id: 'proxy-auth', group: 'Proxy', kind: 'secret-key', key: 'engine.proxy.auth', label: 'Proxy credentials', current: proxyAuthSet,
      value: proxyAuthSet ? 'Saved' : 'Not saved', endpoint: '/v1/settings/proxy-auth', bodyField: 'auth', placeholder: 'user:password',
      explanation: 'Optional user:password, saved in a private file and never shown. Applies to the next session start.' },
    { id: 'proxy-enabled', group: 'Proxy', kind: 'choice', setting: 'proxy', field: 'enabled', key: 'engine.proxy.enabled', label: 'Use proxy',
      current, effective: current, chosen: proxy.enabled ?? null, enabled: Boolean(server), defaultChoice: 'on', choices: ON_OFF_CHOICES,
      value: current === 'on' ? 'On' : 'Off', note: server ? null : 'Set a proxy server to enable the proxy.',
      explanation: 'Routes browser traffic through your proxy. On by default when a server is set. Applies to the next session start.' },
  ];
}
// GEARS36: display labels are separate from the historical FAST_MODE_CHOICES export.
export const DRIVE_CHOICES = Object.freeze([['fast', 'Adaptive'], ['standard', 'Standard'], ['lean', 'Lean']]);
const localModel = (model, chosen) => model === 'configured' ? chosen ?? 'configured' : model;
const compactModel = (settings, facts) => localModel(facts?.writerModel, settings?.engine?.fast?.handbackModel);
const agentModel = (settings, facts) => localModel(facts?.agentMode?.model, settings?.engine?.agentMode?.model);
export function gearsStatusLine(settings, facts) {
  let line = facts?.keyKind === 'openrouter' ? 'Chooser (1st gear): System One via OpenRouter'
    : facts?.keyKind === 'typesafe' ? 'Chooser (1st gear): System One (TypeSafe)' : 'Chooser (1st gear): unavailable';
  if (facts?.writerHost === 'openrouter' || facts?.keyKind === 'openrouter') {
    line += ` · Compact hand-back (2nd gear) via OpenRouter: ${localModel(facts.writerFallback === 'route_default' ? facts.writerServedModel : facts.writerModel, settings?.engine?.fast?.handbackModel) ?? 'route default'}${facts.writerFallback === 'route_default' ? ' (fell back to the route default)' : ''}`;
    line += ` · Agent mode (3rd gear) via OpenRouter: ${facts.agentMode?.enabled === true && facts.gears?.agent === true ? `on, ${agentModel(settings, facts) ?? 'route default'}` : 'off'}`;
  }
  if (facts?.keyMismatch) line += facts.keyPrefix === 'openrouter'
    ? " · key looks like an OpenRouter key but the endpoint is TypeSafe's"
    : " · key looks like a TypeSafe key but the endpoint is OpenRouter's";
  return line;
}
function fastRowsById(settings, options) {
  const { fastKeySet = false, facts: suppliedFacts = null, handbackModels = [], settleFacts, keySlots } = options;
  const typesafeKeySet = keySlots?.typesafeKeySet ?? (fastKeySet && suppliedFacts?.keyKind !== 'openrouter');
  const openRouterKeySet = keySlots?.openRouterKeySet ?? (fastKeySet && suppliedFacts?.keyKind === 'openrouter');
  const anyKeySet = typesafeKeySet || openRouterKeySet;
  // The TUI uses the same closed slot projection without importing the provider.
  const facts = suppliedFacts ?? (keySlots && anyKeySet ? {
    keyKind: typesafeKeySet ? 'typesafe' : 'openrouter', writerHost: openRouterKeySet ? 'openrouter' : null,
    writerModel: openRouterKeySet && settings?.engine?.fast?.handbackModel ? 'configured' : null,
    gears: { agent: openRouterKeySet }, agentMode: { enabled: settings?.engine?.agentMode?.enabled === 'on',
      model: openRouterKeySet && settings?.engine?.agentMode?.model ? 'configured' : null },
  } : null);
  const fast = settings?.engine?.fast ?? {}, agent = settings?.engine?.agentMode ?? {};
  const chosen = fast.mode === 'off' ? 'standard' : fast.mode === 'ultrafast' ? 'fast' : fast.mode ?? null;
  const mode = !anyKeySet ? 'standard' : chosen ?? 'fast';
  const modeLabel = DRIVE_CHOICES.find(([id]) => id === mode)?.[1] ?? 'Standard';
  const settleChoice = settings?.engine?.verification?.settleWaits;
  const settleAuto = settleChoice === undefined || settleChoice === 'auto';
  const settleResolved = settleAuto ? (settleFacts === undefined
    ? resolveSettleWaits('auto', { record: false }) : gearSettle(settleFacts).settle ?? 'on') : settleChoice;
  const onOff = value => value === 'off' ? 'Off' : 'On';
  const openrouter = facts?.writerHost === 'openrouter' || (!Object.hasOwn(facts ?? {}, 'writerHost') && facts?.keyKind === 'openrouter');
  const needsOpenRouter = typesafeKeySet && !openRouterKeySet
    && (keySlots !== undefined || facts?.keyKind === 'typesafe') && !facts?.gears?.agent;
  // Gear 3's own availability (a key on an openrouter|xai chat route) is the one condition: facts.gears.agent carries it (Core: one key
  // of either route kind). The broker TUI passes closed slot facts. Older callers
  // without those facts retain unknown-route behavior. Off is always reachable.
  const agentAvailable = facts?.gears?.agent === true;
  const agentUnknown = facts == null && anyKeySet;
  const agentEnabled = agentAvailable || agentUnknown || agent.enabled === 'on';
  const agentModelShown = agentAvailable || (agentUnknown && agent.enabled === 'on');
  const modelChoices = handbackModels.map(({ id, name }) => [id, name]);
  const fallbackNote = facts?.writerFallback === 'route_default'
    ? `${fast.handbackModel ?? compactModel(settings, facts)} is not available on this key; the route default ${localModel(facts.writerServedModel, fast.handbackModel) ?? compactModel(settings, facts)} is in use.` : null;
  return {
    'fast-key': { kind: 'fast-key', key: 'engine.fast.key', label: 'TypeSafe key', current: typesafeKeySet, check: true,
      value: typesafeKeySet ? 'Configured' : 'Not configured', endpoint: '/v1/settings/fast-key',
      explanation: 'Runs System One, the 1st gear. With no TypeSafe key, System One runs through the OpenRouter key. Kept in a file only APC reads, never shown.' },
    'openrouter-key': { kind: 'fast-key', key: 'engine.openRouter.key', label: 'OpenRouter key', current: openRouterKeySet, check: true,
      value: openRouterKeySet ? 'Configured' : 'Not configured', endpoint: '/v1/settings/openrouter-key',
      explanation: 'Runs the compact hand-back, the 2nd gear, and Agent mode; and System One when no TypeSafe key is saved. Kept in a file only APC reads, never shown.' },
    'gears-status': anyKeySet ? { kind: 'readonly', label: 'Gears', value: gearsStatusLine(settings, facts),
      explanation: 'What the saved keys unlock. Derived from the keys; nothing to set.' } : null,
    'fast-url': { kind: 'text', setting: 'fast', field: 'url', key: 'engine.fast.url', label: 'Chooser endpoint',
      current: fast.url ?? null, value: fast.url ? 'Custom proxy' : `${!typesafeKeySet && openRouterKeySet ? 'OpenRouter' : 'TypeSafe'} (default)`,
      explanation: 'Set only to route through a proxy.' },
    'fast-mode': { kind: 'choice', setting: 'fast', field: 'mode', key: 'engine.fast.mode', label: 'Drive',
      current: mode, effective: mode, chosen, enabled: anyKeySet, defaultChoice: 'fast',
      value: !anyKeySet ? 'Standard' : chosen ? modeLabel : 'Adaptive (default)', choices: DRIVE_CHOICES,
      note: anyKeySet ? null : 'Set either key to enable Adaptive.',
      explanation: "Standard: the agent drives every step (an external agent, or APC's own with Agent mode on). Adaptive: the chooser runs the routine steps; with an OpenRouter key the compact hand-back answers before any agent turn. Lean: the chooser drives without a writer or agent; answers are not checked on the page and are marked unverified." },
    'handback-model': openrouter ? { kind: 'choice', select: true, setting: 'fast', field: 'handbackModel', key: 'engine.fast.handbackModel',
      label: 'Compact hand-back (2nd gear)', choices: modelChoices, current: fast.handbackModel ?? null, chosen: fast.handbackModel ?? null,
      defaultChoice: compactModel(settings, facts), value: fast.handbackModel ?? (compactModel(settings, facts) ? `${compactModel(settings, facts)} (default)` : 'Route default'), note: fallbackNote,
      explanation: 'The model for the compact hand-back. Leave unset to use the route default.' } : needsOpenRouter ? { kind: 'readonly', label: 'Compact hand-back (2nd gear)', value: 'Unavailable', note: 'Needs an OpenRouter key.', explanation: 'Needs an OpenRouter key.' } : null,
    'agent-mode': { kind: 'choice', setting: 'agentMode', field: 'enabled', key: 'engine.agentMode.enabled',
      label: 'Agent mode (3rd gear)', choices: ON_OFF_CHOICES, enabled: agentEnabled, current: agent.enabled ?? 'off', effective: agent.enabled ?? 'off',
      chosen: agent.enabled ?? null, defaultChoice: 'off', value: agent.enabled === 'on' ? 'On' : 'Off',
      // Gear 3 is built: unavailable means this key's route cannot serve it (no key, TypeSafe, another route), never "coming".
      // (gear 3) the Standard note promises the agent drives only when Agent mode is ON; with gear 3 available and Off, no note.
      note: agentAvailable ? (mode === 'standard' && agent.enabled === 'on' ? "In Standard, APC's agent drives every step." : null)
        : agentUnknown ? 'Runs on an OpenRouter key (or a host xAI route).'
        : facts?.keyKind === 'openrouter' || facts?.keyKind === 'xai' ? "Not available on this key's route." : 'Needs an OpenRouter key.',
      explanation: 'On: APC runs the agent itself on the model below — in Adaptive as the third gear after the chooser and the compact hand-back; in Standard as the driving agent. Off: APC is a tool for an external agent.' },
    // The selectable list is OpenRouter's catalogue, so it is offered only on an OpenRouter key; another route (or the TUI, which
    // cannot see the route) takes a typed model id and shows its default.
    'agent-model': agentModelShown ? { kind: 'choice', select: true, setting: 'agentMode', field: 'model', key: 'engine.agentMode.model',
      label: 'Agent model (3rd gear)', choices: openrouter ? modelChoices : [], current: agent.model ?? null, chosen: agent.model ?? null,
      defaultChoice: agentModel(settings, facts), value: agent.model ?? (agentModel(settings, facts) ? `${agentModel(settings, facts)} (default)` : 'Route default'),
      explanation: 'The model APC uses when Agent mode is on.' } : needsOpenRouter ? { kind: 'readonly', label: 'Agent model (3rd gear)', value: 'Unavailable', note: 'Needs an OpenRouter key.', explanation: 'Needs an OpenRouter key.' } : null,
    'settle-waits': { kind: 'choice', setting: 'verification', field: 'settleWaits', key: 'engine.verification.settleWaits',
      label: 'Settle waits', current: settleChoice, effective: settleAuto ? `auto → ${settleResolved}` : settleResolved,
      value: onOff(settleChoice), displayValue: settleAuto ? `Auto → ${onOff(settleResolved)}` : onOff(settleChoice), chosen: settleChoice ?? null, defaultChoice: 'auto', choices: SETTLE_CHOICES,
      explanation: 'Auto: off in every mode. Choose On to keep settle waits.' },
    'task-links': { kind: 'choice', setting: 'presentation', field: 'taskLinks', key: 'engine.presentation.taskLinks',
      // ENTRYHINTS1112 (ruling 215): with no choice made, Task links follows Entry hints (on by default).
      label: 'Task links', current: settings?.engine?.presentation?.taskLinks ?? taskLinksDefault(settings), effective: settings?.engine?.presentation?.taskLinks ?? taskLinksDefault(settings),
      chosen: settings?.engine?.presentation?.taskLinks ?? null, defaultChoice: taskLinksDefault(settings),
      value: `${(settings?.engine?.presentation?.taskLinks ?? taskLinksDefault(settings)) === 'on' ? 'On' : 'Off'}${settings?.engine?.presentation?.taskLinks == null ? ' (default)' : ''}`, choices: ON_OFF_CHOICES,
      explanation: 'Show up to four links whose visible words match the accepted task within the compact reply. Off keeps the ordinary selection. With no choice made here, it is on while Entry hints is on.' },
    'arrival-motion': { kind: 'choice', setting: 'presentation', field: 'arrivalMotion', key: 'engine.presentation.arrivalMotion',
      label: 'Arrival motion', current: settings?.engine?.presentation?.arrivalMotion ?? 'off', effective: settings?.engine?.presentation?.arrivalMotion ?? 'off', value: onOff(settings?.engine?.presentation?.arrivalMotion ?? 'off'), choices: ON_OFF_CHOICES,
      explanation: "Small mouse and scroll movements after the first page of each site opens. Off by default: on, they add 1 to 2 seconds there. A bot check gets its own either way. Applies to every mode." },
    'window-grow': { kind: 'choice', setting: 'presentation', field: 'windowGrow', key: 'engine.presentation.windowGrow',
      label: 'Window grow', current: settings?.engine?.presentation?.windowGrow ?? WINDOW_GROW_DEFAULT, effective: settings?.engine?.presentation?.windowGrow ?? WINDOW_GROW_DEFAULT,
      value: ({ off: 'Off', run: 'Run', all: 'All' })[settings?.engine?.presentation?.windowGrow ?? WINDOW_GROW_DEFAULT], choices: WINDOW_GROW_CHOICES,
      explanation: `Grow the window instead of scrolling, up to three screens: the browser starts on a taller screen and shows more of a page at once when the agent needs it. Run: when the agent scrolls or acts below the view; the finish's picture stays one screen. All: also to show a whole answer at the finish. Off: the window and the screen as before. ${({ off: 'Off', run: 'Run', all: 'All' })[WINDOW_GROW_DEFAULT]} by default; a change applies to the next browser launch.` },
  };
}
// CAPTCHAVISION1712: three rows, Off by default. The picture is sent only to a server on this computer.
function captchaVisionRows(settings) {
  const vision = settings?.engine?.captchaVision ?? {};
  const chosen = vision.enabled ?? null, current = chosen === 'on' ? 'on' : 'off';
  return [
    { id: 'typed-code-vision', group: 'Person and consent', kind: 'choice', setting: 'captchaVision', field: 'enabled', key: 'engine.captchaVision.enabled',
      label: 'Typed-code vision reader', current, effective: current, chosen, defaultChoice: 'off', choices: ON_OFF_CHOICES,
      value: `${current === 'on' ? 'On' : 'Off'}${chosen === null ? ' (default)' : ''}`,
      explanation: 'On: a local vision model on this computer reads typed-code pictures. Off: tesseract, where installed. Needs the server below.' },
    { id: 'typed-code-vision-url', group: 'Person and consent', kind: 'text', setting: 'captchaVision', field: 'url', key: 'engine.captchaVision.url',
      label: 'Vision reader server', current: vision.url ?? null, value: vision.url ?? 'None (default)',
      explanation: 'An OpenAI-compatible address on this computer (127.0.0.1 or localhost). Nothing else is accepted.' },
    { id: 'typed-code-vision-model', group: 'Person and consent', kind: 'text', setting: 'captchaVision', field: 'model', key: 'engine.captchaVision.model',
      label: 'Vision reader model', current: vision.model ?? null, value: vision.model ?? 'default',
      explanation: 'The model name that server knows. Blank sends "default".' },
  ];
}
function browserFeatureRow(settings, field, label, defaultChoice, explanation) {
  const chosen = settings?.engine?.browser?.[field] ?? null;
  const current = chosen ?? defaultChoice;
  return { kind: 'choice', setting: 'browser', field, key: `engine.browser.${field}`, label,
    current, effective: current, chosen, defaultChoice, choices: ON_OFF_CHOICES,
    value: `${current === 'on' ? 'On' : 'Off'}${chosen === null ? ' (default)' : ''}`, explanation };
}
const fastRow = id => (settings, options, fastRows) => fastRows[id];
// ENTRYHINTS1112 (ruling 215; owner, 11 Dec 2026: "make sure there's a Setting inside engine settings"). One row a key
// of engine.entryHints, each read by the engine on the next navigate: no restart.
const taskLinksDefault = settings => (settings?.engine?.entryHints?.enabled === 'off' ? 'off' : 'on');
// (The terminal app shows an explanation on one line and cuts it at the window's width: each one says the fact that
// matters in its first sentence, 75 characters at most, so it is whole in an 80-column window.)
export const ENTRY_HINTS_ROWS = Object.freeze([
  Object.freeze({ id: 'entry-hints', field: 'enabled', label: 'Entry hints', choices: Object.freeze([['on', 'On'], ['off', 'Off']]),
    explanation: "Keeps a map of each site's entry pages and offers them to an agent's task. The map holds a site's pages for ordering, booking, signing in, tracking and the like, so an agent does not have to look for them when it arrives. Off: no map is read, kept or offered, and every reply is as it was before this feature. A change applies to the next navigate." }),
  Object.freeze({ id: 'entry-hints-outside', field: 'outside', label: 'Outside lookups', choices: Object.freeze([['public', 'Public sites'], ['all', 'All sites'], ['off', 'Off']]),
    explanation: "Sends a site's name outside; default: no vault, signed-in or private sites. To find a site's pages and subdomains, APC asks public outside services (certificate and web indexes); the site's name is sent to those services and nothing else is. Public sites: never for a site in your vault, a site you are signed in to, or a private or local address. All sites: those too. Off: no outside service is asked. A change applies to the next navigate." }),
  Object.freeze({ id: 'entry-hints-landing', field: 'landing', label: 'Direct landing', choices: Object.freeze([['auto', 'Automatic'], ['offer', 'Offer only'], ['off', 'Off']]),
    explanation: "A navigate to a site's front page may land on the page the task starts on. Automatic: when the map is sure which page that is, the navigate lands there and says so. Offer only: the page is listed for the agent to choose. Off: the front page as asked, with no entry page singled out. A change applies to the next navigate." }),
  Object.freeze({ id: 'entry-hints-probe', field: 'probe', label: 'Probing', choices: Object.freeze([['on', 'On'], ['off', 'Off']]),
    explanation: "Tries a short list of likely addresses on a site, such as /order or /login. It also tries subdomains such as order., to find pages nothing links to. Off: only what the site itself shows or publishes is read. A change applies to the next navigate." }),
  Object.freeze({ id: 'entry-hints-shared', field: 'shared', label: 'Shared map', choices: Object.freeze([['receive', 'Receive'], ['sync', 'Receive and share'], ['off', 'Off']]),
    explanation: "Uses the map of public pages your team shares, and can add to it. Receive: this installation uses that map. Receive and share: it also adds what it learns of public pages; never a signed-in page, an address with anything personal in it, or the words of a task. Off: only this installation's own map. A change applies to the next navigate." }),
  Object.freeze({ id: 'entry-hints-sign-in-rebuild', field: 'signInRebuild', label: 'Rebuild sign-in list', choices: Object.freeze([['off', 'Off'], ['on', 'On']]),
    explanation: "Rebuild the signed-in site list after an unexpected close. The list names the sites you may be signed in to. On: APC reads the site names in this browser profile's cookie file; only site names, never a cookie's value. Each site with any cookie counts as signed in, and outside lookups skip all of them. Off: after an unexpected close the list is unknown and outside lookups skip every site until a sign-in is seen. A change applies at the next start." }),
]);
const entryHintsRow = ({ field, label, choices, explanation }) => settings => {
  const chosen = settings?.engine?.entryHints?.[field] ?? null, current = chosen ?? ENTRY_HINTS_DEFAULTS[field];
  const shown = choices.find(([id]) => id === current)?.[1] ?? current;
  return { kind: 'choice', setting: 'entryHints', field, key: `engine.entryHints.${field}`, label, current, effective: current, chosen,
    defaultChoice: ENTRY_HINTS_DEFAULTS[field], choices, value: `${shown}${chosen === null ? ' (default)' : ''}`, explanation };
};
// ONE order for both interfaces. Future pacing/reply rows insert here; the renderer only walks rows.
// What the engine keeps of its own logs. These three are kept in a file of their own (src/apc-logs-settings.mjs); the
// caller hands their values in as `options.logs`, and a change goes through the same setter as every other row here.
export const LOGS_KEEP_CHOICES = Object.freeze([[1, '1 day'], [7, '7 days'], [14, '14 days'], [30, '30 days'], [90, '90 days'], [365, '1 year'], ['never', 'Never delete']]);
export const LOGS_SIZE_CHOICES = Object.freeze([[50, '50 MiB'], [200, '200 MiB'], [1000, '1,000 MiB'], [5000, '5,000 MiB'], [20000, '20,000 MiB']]);
const LOGS_ROWS = Object.freeze([
  { id: 'logs-diagnostics', field: 'diagnostics', label: 'Detailed log rows', defaultChoice: 'off', choices: Object.freeze([['off', 'Off'], ['on', 'On']]), word: value => `${value}`,
    explanation: 'Write detailed rows to each session’s journal, for finding a fault. Off keeps what these screens and status need. Takes hold within seconds.' },
  { id: 'logs-keep-days', field: 'keepDays', label: 'Keep logs for', defaultChoice: 14, choices: LOGS_KEEP_CHOICES, word: value => `${value} days`,
    explanation: 'Logs of ended sessions older than this are deleted. Never delete keeps every log, whatever the size limit says.' },
  { id: 'logs-max-mib', field: 'maxMiB', label: 'Logs size limit', defaultChoice: 200, choices: LOGS_SIZE_CHOICES, word: value => `${value} MiB`,
    explanation: 'All sessions’ logs together. Over the limit, the logs of ended sessions are deleted, the oldest first.' },
]);
// The record of what an agent did (src/apc-history.mjs): whether it is kept, and for how long. Kept in a file of their
// own too (src/apc-history-settings.mjs); the caller hands their values in as `options.history`.
export const HISTORY_KEEP_CHOICES = Object.freeze([[30, '30 days'], [90, '90 days'], [365, '1 year'], [730, '2 years'], ['never', 'Never delete']]);
const HISTORY_ROWS = Object.freeze([
  { id: 'history-enabled', part: 'history', field: 'enabled', label: 'History of actions', defaultChoice: 'on', choices: Object.freeze([['on', 'On'], ['off', 'Off']]), word: value => `${value}`,
    explanation: 'Keep a record of every action an agent takes: when, where, what, and what came of it. Never what was typed.' },
  { id: 'history-keep-days', part: 'history', field: 'keepDays', label: 'Keep history for', defaultChoice: 365, choices: HISTORY_KEEP_CHOICES, word: value => `${value} days`,
    explanation: 'History older than this is deleted. Never delete keeps all of it.' },
]);
const logsRow = ({ part = 'logs', field, label, defaultChoice, choices: listed, word, explanation }) => (settings, options) => {
  const saved = options?.[part]?.[field], current = saved === undefined ? defaultChoice : saved;
  // A value a person wrote into the file by hand is shown as it is.
  const choices = listed.some(([id]) => id === current) ? listed : [...listed, [current, word(current)]];
  return { kind: 'choice', logs: true, setting: part, field, key: `engine.${part}.${field}`, label, current, effective: current,
    chosen: current === defaultChoice ? null : current, defaultChoice, choices,
    value: `${choices.find(([id]) => id === current)[1]}${current === defaultChoice ? ' (default)' : ''}`, explanation };
};
// The Driver position is reserved above Drive. No last-session declaration is exposed by the landed viewer,
// so this round must not infer a driver from a saved model preference (DESIGN §8, item 7f skipped).
export const ENGINE_SETTINGS_TABLE = Object.freeze([
  ...['fast-key', 'openrouter-key', 'gears-status', 'fast-url'].map(id => Object.freeze({ group: 'Engine key', id, row: fastRow(id) })),
  ...['fast-mode', 'handback-model', 'agent-mode', 'agent-model'].map(id => Object.freeze({ group: 'Drive', id, row: fastRow(id) })),
  Object.freeze({ group: 'Drive', id: 'driving-model', row: (settings, { facts, fastKeySet = false, keySlots }) => ({ kind: 'readonly', label: 'Driving model',
    value: facts?.gears?.agent === true && facts?.agentMode?.enabled === true ? `APC's agent: ${agentModel(settings, facts) ?? 'route default'}`
      // (Sol r2 P1) the TUI cannot see the route (facts: null): with Agent mode on it names the condition instead of an external driver.
      : facts == null && keySlots?.openRouterKeySet && settings?.engine?.agentMode?.enabled === 'on' ? `APC's agent: ${settings?.engine?.agentMode?.model ?? 'route default'}`
      : facts == null && keySlots === undefined && fastKeySet && settings?.engine?.agentMode?.enabled === 'on' ? "APC's agent, where the key's route runs it" : 'Declared by the driving agent',
    explanation: 'The model in force is supplied by the driving agent. Use Override for a host that declares nothing.' }) }),
  Object.freeze({ group: 'Drive', id: 'model', row: settings => ({ kind: 'model', key: 'engine.agentModel', label: 'Override',
    value: settings?.engine?.agentModel == null ? 'Not declared' : typeof settings.engine.agentModel === 'string' ? settings.engine.agentModel : 'Per-host map',
    explanation: 'For hosts that declare nothing. Enter a model name, a host map as JSON, or blank to clear.' }) }),
  // STEALTHSWITCH1612 (the owner, 16 Dec 2026): stealth features, on by default; one word of its own (engine.stealth).
  Object.freeze({ group: 'Browser', id: 'stealth', row: settings => {
    const chosen = settings?.engine?.stealth ?? null;
    const current = chosen === 'off' ? 'off' : 'on';
    return { kind: 'choice', setting: 'stealth', key: 'engine.stealth', label: 'Stealth features', current, effective: current, chosen,
      defaultChoice: 'on', choices: ON_OFF_CHOICES, value: `${current === 'on' ? 'On' : 'Off'}${chosen === null ? ' (default)' : ''}`,
      explanation: 'On: the hardened browser driver, the host graphics report, key-by-key search typing where chosen, arrival motion and the hardened Firefox browser. Off: the stock driver and none of these. Applies to the next new browser session (typing and motion from the next operation). Automatic verification solving has its own switch.' };
  } }),
  Object.freeze({ group: 'Browser', id: 'host-graphics', row: settings => {
    const chosen = settings?.engine?.browser?.hostGraphics ?? null;
    const current = chosen ?? 'fake';
    const label = HOST_GRAPHICS_CHOICES.find(([id]) => id === current)?.[1] ?? current;
    return { kind: 'choice', setting: 'browser', field: 'hostGraphics', key: 'engine.browser.hostGraphics',
      label: 'Host graphics', current, effective: current, chosen, defaultChoice: 'fake', choices: HOST_GRAPHICS_CHOICES,
      value: `${label}${chosen === null ? ' (default)' : ''}`,
      explanation: 'On starts the host GPU. Fake graphics presents the host report without starting it. Off leaves the software renderer’s own strings. Applies to the next new browser session.' };
  } }),
  Object.freeze({ group: 'Browser', id: 'search-typing', row: settings => browserFeatureRow(settings, 'searchTyping', 'Type search key by key', 'off',
    'Type search text key by key. Applies to the next search operation.') }),
  Object.freeze({ group: 'Browser', id: 'webrtc-policy', row: settings => {
    const chosen = settings?.engine?.browser?.webrtcPolicy ?? null;
    const current = chosen ?? 'proxied';
    const label = WEBRTC_POLICY_CHOICES.find(([id]) => id === current)?.[1] ?? current;
    return { kind: 'choice', setting: 'browser', field: 'webrtcPolicy', key: 'engine.browser.webrtcPolicy',
      label: 'WebRTC address policy', current, effective: current, chosen, defaultChoice: 'proxied', choices: WEBRTC_POLICY_CHOICES,
      value: `${label}${chosen === null ? ' (default)' : ''}`,
      explanation: 'Keeps WebRTC (browser calls and peer connections) to the browser’s proxy: no UDP outside it, so a page cannot learn this computer’s own address beside the proxy’s. Calls then connect only through a relay over TCP, with more latency. When proxied: only while an egress proxy is set. Always: every browser session. Off: Chrome’s own handling. Applies to the next new browser session; a browser that runs off the record (the app command’s challenge recovery) is not covered.' };
  } }),
  Object.freeze({ group: 'Pace and replies', id: 'settle-waits', row: fastRow('settle-waits') }),
  Object.freeze({ group: 'Pace and replies', id: 'replies', row: repliesRow }),
  Object.freeze({ group: 'Pace and replies', id: 'arrival-motion', row: fastRow('arrival-motion') }),
  Object.freeze({ group: 'Pace and replies', id: 'window-grow', row: fastRow('window-grow') }),
  Object.freeze({ group: 'Pace and replies', id: 'task-links', row: fastRow('task-links') }),
  ...ENTRY_HINTS_ROWS.map(row => Object.freeze({ group: 'Entry hints', id: row.id, row: entryHintsRow(row) })),
  ...HISTORY_ROWS.map(row => Object.freeze({ group: 'History', id: row.id, row: logsRow(row) })),
  ...LOGS_ROWS.map(row => Object.freeze({ group: 'Logs', id: row.id, row: logsRow(row) })),
]);
export function engineSettingsRows(settings, options = {}, table = ENGINE_SETTINGS_TABLE) {
  const fastRows = fastRowsById(settings, options);
  return table.flatMap(({ group, id, row }) => {
    const result = row(settings, options, fastRows);
    return result ? [{ ...result, group, id }] : [];
  });
}
export function fastModeRows(settings, options = {}) {
  const rows = fastRowsById(settings, options);
  return ENGINE_SETTINGS_TABLE.flatMap(({ group, id }) => rows[id] ? [{ ...rows[id], group, id }] : []);
}
// OAUTH16 (16 Nov 2026): per provider, the default account sign-in offers lead with and whether it is used without asking.
// `oauthAccounts` are the caller's saved accounts ({identityId, provider, label}: registered accounts and, where the caller
// has the open vault, the vault's provider logins); labels are masked here. No vault or kernel is read by this model.
export const OAUTH_MODE_CHOICES = Object.freeze([['ask', 'Ask first'], ['use', 'Use without asking']]);
const OAUTH_NAMES = Object.freeze({ google: 'Google', microsoft: 'Microsoft', github: 'GitHub' });
export function oauthSettingsRows(settings, { oauthAccounts = [] } = {}) {
  return OAUTH_DEFAULT_PROVIDERS.flatMap(provider => {
    const name = OAUTH_NAMES[provider], { default: chosen, mode } = oauthPreference(settings, provider);
    const seen = new Set(), accounts = [];
    for (const row of Array.isArray(oauthAccounts) ? oauthAccounts : []) {
      if (row?.provider !== provider || typeof row.identityId !== 'string' || seen.has(row.identityId)) continue;
      seen.add(row.identityId);
      accounts.push([row.identityId, `${maskAccountLabel(row.label || 'Saved account')}${row.source === 'vault' ? ' (vault login)' : ''}`]);
    }
    const known = chosen === null || seen.has(chosen);
    if (!known) accounts.push([chosen, 'Saved account (not listed now)']);
    const choices = [[null, 'None'], ...accounts];
    const savedMode = settings?.broker?.oauth?.[provider]?.mode ?? null;
    return [
      { id: `oauth-${provider}-default`, group: 'Sign-in accounts', kind: 'choice', broker: true, setting: 'oauth', provider, field: 'default',
        key: `broker.oauth.${provider}.default`, label: `${name} default account`, current: chosen, effective: chosen, chosen,
        defaultChoice: null, choices, value: choices.find(([id]) => id === chosen)[1],
        // (The app lists the registered accounts; the TUI also lists the vault's logins.)
        note: known ? null : 'Not in this list: it may be a vault login (the broker TUI lists those) or an account no longer saved. Sign-in offers use it while it is a saved account or vault login, and suggest the next account in your order otherwise.',
        // ACCOUNTORDER (6.6): the drop-down stays; choosing here puts the account on top of the order in Broker › Accounts.
        explanation: `The top of your ${name} sign-in order (Broker › Accounts, where you arrange the rest): the account sign-in offers suggest first. Choosing one here puts it on top. Saved accounts and the vault's ${name} logins are listed, masked. None: no default, your order is kept, and every sign-in asks.` },
      { id: `oauth-${provider}-mode`, group: 'Sign-in accounts', kind: 'choice', broker: true, setting: 'oauth', provider, field: 'mode',
        key: `broker.oauth.${provider}.mode`, label: `${name} default use`, current: mode, effective: mode, chosen: savedMode,
        defaultChoice: 'ask', choices: OAUTH_MODE_CHOICES, value: OAUTH_MODE_CHOICES.find(([id]) => id === mode)[1],
        note: mode === 'use' && chosen === null ? `Choose a ${name} default account for this to apply.` : null,
        explanation: `Ask first: the agent suggests the ${name} default and asks you. Use without asking: when you asked the agent to log in, it signs in with the default without asking — only the top account itself; when it is not available the next one in your order is suggested and asked. The engine never signs in by itself.` },
    ];
  });
}
export function settingsSectionRows(settings, options = {}) {
  const transferMode = settings?.broker?.transferMode ?? 'sobriety';
  const paymentMode = settings?.broker?.paymentMode ?? 'off';
  const siteBinding = settings?.broker?.siteBinding ?? false;
  const sobrietyPolicy = settings?.broker?.sobrietyPolicy ?? 'tiered';
  const sobrietyEscalation = settings?.broker?.sobrietyEscalation ?? 'human';
  const pinConfigured = typeof settings?.broker?.pinSalt === 'string' && typeof settings?.broker?.pinHash === 'string';
  return [
    // TUILAYOUT21 (GLM Worker 3, 11 Dec, on a reviewer's sweep): the Engine page's first screen at 30 rows must still
    // reach "Person and consent", as it did at the seal, where five lines were to spare. The Entry hints group is seven
    // lines (a heading and six rows), so in the engine table's own order it pushed that heading two lines below the fold.
    // The rows stay in the engine table, where both interfaces walk them (engineSettingsRows); on the page they are drawn
    // last of the groups that are always there, after Proxy. So the first screen at 30 rows is the seal's again, and the
    // first screen at 60 rows still reaches "Proxy server", as it did at the seal. Nothing is hidden and nothing is cut.
    ...engineSettingsRows(settings, options).filter(row => !['Entry hints', 'History', 'Logs'].includes(row.group)),
    { id: 'challenge-person', group: 'Person and consent', kind: 'verification', setting: 'challenge', key: 'engine.challenge', label: 'Verification consent',
      value: challengePolicy(settings?.engine?.challenge),
      explanation: 'Help with remaining website puzzles in new sessions. Simple checkbox, hold and wait checks stay automatic.' },
    { id: 'challenge-solver', group: 'Person and consent', kind: 'challenge-solver', setting: 'challenge', key: 'engine.challenge.autoSolve', label: 'Verification solving',
      value: PERSON_CHOICES.challengeAutoSolve[settings?.engine?.challenge?.autoSolve === 'off' ? 1 : 0],
      explanation: 'APC completes the complex verification challenges itself (image grids, click-target and slider puzzles) with local, offline models, before any person help is offered. apc setup installs the models on this machine (apc doctor says whether they are there). Off leaves every complex challenge for the person.' },
    { id: 'signin-person', group: 'Person and consent', kind: 'person', setting: 'signIn', key: 'engine.signIn.person', label: 'Sign-in route',
      choices: PERSON_CHOICES.signIn, value: settings?.engine?.signIn?.person ?? 'agent', explanation: 'The agent with the broker, or you at the window.' },
    cookieBannersRow(settings),
    { id: 'handoff', group: 'Person and consent', kind: 'handoff', key: 'engine.handoff', label: 'Local handoff window', value: settings?.engine?.handoff ?? 'off', explanation: 'Local opens new sessions minimized, ready for a person to take over.' },
    { id: 'account-eval', group: 'Person and consent', kind: 'account-eval', key: 'engine.accountLane.eval', label: 'Eval on account pages',
      value: settings?.engine?.accountLane?.eval ?? 'on',
      explanation: 'Lets an agent run its own JavaScript in an account\'s signed-in page, where it can read that page\'s cookies and storage. Off refuses eval there; the other account-lane ops are unaffected.' },
    // CAPTCHAVISION1712: the typed-code reader's local vision model, last of the group. Off by default; the person's alone.
    ...captchaVisionRows(settings),
    { id: 'transfer', group: 'Secret transfers', kind: 'gate', label: 'Transfer gate', value: TRANSFER_MODE_CHOICES.find(row => row.mode === transferMode)?.label,
      explanation: 'Checks logins and other outbound secret transfers. Payment details have a separate setting below.' },
    { id: 'payment-release', group: 'Secret transfers', kind: 'payment-gate', key: 'broker.paymentMode',
      label: 'Payment details release', current: paymentMode, choices: PAYMENT_CHOICES,
      value: PAYMENT_CHOICES.find(([mode]) => mode === paymentMode)?.[1] ?? OLDER_PAYMENT_WORDS[paymentMode],
      explanation: 'Cards, bank accounts and crypto wallets. By default your agent fills them and pays without asking you; it never sees the numbers. Ask me once: one Relay approval per purchase covers that item on that site, every field and the payment frame. Ask me once confirms a release without verifying that a person is present. Anyone at this computer, including an agent with terminal access, can approve it. Sites are judged only when the Payment site check below is on. A form that would send the details over plain http is always refused. With any non-legacy payment mode, the broker refuses private keys, mixed login and payment batches, and fills with missing page evidence.' },
    ...sobrietySettingRows({ sobrietyPolicy, sobrietyEscalation }).map(row => ({ ...row, group: 'Secret transfers',
      label: row.setting === 'sobrietyPolicy' ? 'Sobriety policy' : 'Sobriety escalation', value: row.setting === 'sobrietyPolicy' ? sobrietyPolicy : sobrietyEscalation,
      explanation: row.setting === 'sobrietyPolicy' ? 'Cycle model review, tiered rules, or human relay.' : 'Risky tiered transfers use this escalation; approval mode always requires a model and you.' })),
    cardFillRow(settings),
    paymentSiteCheckRow(settings),
    addressSaveRow(settings),
    passkeyCaptureRow(settings),
    { id: 'password-import', group: 'Secret transfers', kind: 'choice', broker: true, setting: 'agentImport', key: 'broker.agentImport', label: 'Agent password import', current: settings?.broker?.agentImport ?? 'on', defaultChoice: 'on', choices: [['on', 'On'], ['off', 'Off']], value: (settings?.broker?.agentImport ?? 'on') === 'on' ? 'On' : 'Off', explanation: 'On lets an agent read an export inside APC and ask you once in Relay before anything is written. The agent never sees a password. Off refuses agent imports; you can still import in the app.' },
    { id: 'site-binding', group: 'Secret transfers', kind: 'site-binding', label: 'Site binding', value: siteBinding ? 'On' : 'Off', explanation: 'On limits secret fills to the saved site and its subdomains. Off gives agent-created entries the same transfer policy as person-created entries. A profile’s This site only lock restricts fills in either mode.' },
    { id: 'pin', group: 'Secret transfers', kind: 'pin', label: 'Relay PIN', value: pinConfigured ? 'Configured' : 'Not configured', explanation: 'Use this four-digit PIN to approve requests in the Relay tab.' },
    ...['remember', 'use'].map(setting => ({ id: `knowledge-${setting}`, group: 'Site knowledge', kind: 'knowledge', setting, key: `engine.siteKnowledge.${setting}`, label: `${setting === 'remember' ? 'Remember' : 'Use'} site knowledge`, value: settings?.engine?.siteKnowledge?.[setting] === false ? 'Off' : 'On', explanation: setting === 'remember' ? 'Remember what APC learns itself. Off keeps existing knowledge. Applies from the next command.' : 'Use site knowledge from any source. Off compiles pages cold. Applies from the next command.' })),
    ...oauthSettingsRows(settings, options),
    ...proxyRows(settings, options),
    ...engineSettingsRows(settings, options).filter(row => row.group === 'Entry hints'),
    // (The History and Logs groups are drawn after it, for the same reason: the first screen stays what it was.)
    ...engineSettingsRows(settings, options).filter(row => row.group === 'History'),
    ...engineSettingsRows(settings, options).filter(row => row.group === 'Logs'),
    ...(options.cloud ? [{ id: 'cloud-key', group: 'APC engine', kind: 'cloud-key', key: 'engine.apcCloud.key', label: 'Key from your email',
      current: options.cloud.keySet, value: options.cloud.keySet ? 'Saved' : 'Not saved', for: new URL(options.cloud.url).origin,
      explanation: `Save key for ${new URL(options.cloud.url).origin}. The key is kept in a private file and never shown.` }, cloudKeyBindingRow(options.cloud)] : []),
  ];
}
