// AGENTSET20. Pure catalogue and edits; the same validators as the TUI.
import { compactSettings, validatedSettings, validatedReplaySettings, normalizeSiteOrigin, APC_REPLAY_SCHEMA } from './apc-settings-schema.mjs';
import { parseDuration, durationWords } from './session-life.mjs';
import { challengePolicy } from './challenge-view.mjs';
import { WINDOW_GROW_DEFAULT } from './window-grow.mjs';
import { ENTRY_HINTS_DEFAULTS } from './entry-hints.mjs';
export const PERSON_REMEDY = 'the person changes this in the APC TUI, Engine tab';
const entries = [
  ['engine.siteKnowledge.remember', 'agent', 'remember what APC learns itself; applies from the next command', 'true or false; absent means true'],
  ['engine.siteKnowledge.use', 'agent', 'use site knowledge from any source; applies from the next command', 'true or false; absent means true'],
  ['engine.claimIdleMs', 'person', 'release idle agent claims without closing the browser', '1 to 60 minutes'],
  ['engine.useOpenSession', 'person', 'use an open session that is free', 'true or false; absent means true'],
  ['engine.idleTimeoutMs', 'agent', 'session life', '60 seconds to 2147483647 milliseconds; never or keep'],
  ['engine.keepAwake', 'person', 'keep proven signed-in sessions awake while idle', 'off, 1h, 4h or until-closed; absent means off'],
  ['engine.keepAwakeExcept', 'person', 'sites where keep-awake is never used', 'an array of canonical web origins; absent means none'],
  ['engine.closeAfterMs', 'agent', 'session life', '60 seconds to 2147483647 milliseconds; never (absent means never)'],
  ['engine.sites', 'agent', 'session life', 'rows with canonical origin and idle (duration or keep), closeAfter (duration or never), or both'],
  ['engine.signIn.person', 'agent', 'which sign-in route replies lead with; the transfer gate still decides every release', 'agent or window'],
  ['engine.handoff', 'agent', 'whether a session keeps a window it can show the person', 'off or local; applies at next launch'],
  ['engine.agentModel', 'agent', 'the declared model for receipts', 'null, a name up to 256 characters without controls, or a map keyed by default, claude-code, codex, opencode, hermes, goose, gemini-cli, cursor or apc-harness'],
  ['engine.taskDone.items', 'agent', 'report detail', 'full, fixes or names'],
  ['engine.cookieBanners', 'agent', 'what APC does on its own with a cookie-consent banner: leave it to the agent (or the person instructing it), accept all, or reject all (the site keeps only the cookies it needs); a chosen answer is given when a page opens and when a banner covers what is about to be pressed; applies from the next command', 'agent, accept or reject; absent means agent'],
  // WEBRTCPREF (17 Nov 2026): agents may set the WebRTC address policy, as engine.cookieBanners.
  ['engine.browser.webrtcPolicy', 'agent', 'whether WebRTC is kept to the browser\'s proxy (no UDP outside it, so a page cannot learn this computer\'s own address; calls then connect only through a relay over TCP): while an egress proxy is set, in every browser, or never; a browser that runs off the record is not covered; applies to the next browser session', 'proxied, all or off; absent means proxied'],
  ['engine.cardFill', 'agent', 'who fills a released card on Chromium: the broker\'s own fill, the browser\'s own autofill where it can (auto), or the browser\'s only; the broker keeps custody either way and the browser saves nothing; applies from the next fill', 'engine, auto or browser; absent means auto'],
  ['replay.mode', 'agent', 'replay preference; APC_REPLAY still overrides it', 'off, on-request or always (shown as Automatic (experimental): every finished task on this machine is recorded, your own agent\'s included, a record that tasks ran on these sites is kept on this machine. On a repeat of the exact same task from the same start page, the engine\'s own drive may repeat the recorded opening by itself. Nothing else is replayed automatically.); applies at next launch'],
  ['siteAccounts', 'agent', 'forget only; remembering stays in sign-in flows', 'forgetAccount with site and provider; clears matching remembered choices across vault scopes'],
  // D2 (SIGNINLANE01419): the person's, not an agent's (whether an agent may switch it is not ruled; the conservative side).
  ['engine.signIn.rememberDevice', 'person', 'whether signIn ticks the sign-in form\'s own "Remember this device" box (one of three whole English labels, in the password\'s own form; never unticked, nothing enrolled) before it signs in', 'true or false; absent means true'],
  ['engine.challenge.person', 'person', 'the person consents to being asked to solve a site verification', 'off, chat, request-open or auto-open'],
  ['engine.challenge', 'person', 'verification help and window consent belong to the person', 'enabled, ordered chat/window methods and window ask/auto; applies to new sessions'],
  ['engine.challenge.enabled', 'person', 'whether the person can be asked to help with a remaining verification puzzle', 'true or false; applies to new sessions'],
  ['engine.challenge.methods', 'person', 'the permitted help methods in the person\'s preferred order', 'chat, window or both, in preferred order; applies to new sessions'],
  ['engine.challenge.window', 'person', 'whether a verification window can open without asking', 'ask or auto; applies to new sessions'],
  ['engine.challenge.autoSolve', 'person', 'whether the engine itself solves the complex verification challenges (image grids, point-select, slider puzzles) that its automatic simple checks do not cover, with local models before any person help is offered', 'on or off; absent means on; applies to new sessions'],
  ['engine.browser.hostGraphics', 'person', 'host graphics for the next browser session', 'on (real GPU), fake (report only) or off; absent means fake'],
  ['engine.browser.searchTyping', 'person', 'type search text key by key on the next search operation', 'on or off; absent means off'],
  ['engine.accountLane.eval', 'person', 'whether eval runs on an account\'s signed-in page (identityId); an eval there can read that page\'s cookies and storage', 'on or off; absent means on'],
  ['engine.presentation.taskLinks', 'person', 'task-word selection of compact links in replies', 'on or off; absent follows engine.entryHints.enabled (on)'],
  ['engine.entryHints.enabled', 'person', 'a map of each site\'s pages for agents: `entries` on arrival, the siteMap op, search by the site\'s own pattern', 'on or off; absent means on; applies to the next navigate'],
  ['engine.siteRouter.enabled', 'person', 'run a person-installed mapped-site operation without starting a browser; applies at the next session start', 'on or off; absent means off'],
  ['engine.autoMap.enabled', 'person', 'Learn from visits. APC remembers which reads a site answers while you or an agent use it, and sends the site a few requests of its own to check them. It also keeps a task it saw you do there as a draft: a draft sends nothing by itself and runs only after you have added it (apc site drafts, apc site add-draft). It keeps your sign-in for those sites, encrypted on this computer, to run them later without a browser. See or delete what it learned: apc site list, apc site remove.', 'on or off; absent means off'],
  ['engine.entryHints.outside', 'person', 'whether public outside services are asked about a site (its name is sent to them); never for vault, signed-in or private sites unless all', 'public, all or off; absent means public'],
  ['engine.entryHints.landing', 'person', 'whether a navigate to a site\'s front page lands on the page the map is sure the task starts on', `auto, offer or off; absent means ${ENTRY_HINTS_DEFAULTS.landing}`],
  ['engine.entryHints.probe', 'person', 'whether likely unlinked addresses and subdomains of a site are checked', 'on or off; absent means on'],
  ['engine.entryHints.shared', 'person', 'the team\'s shared map of public pages: used, used and added to, or neither', 'receive, sync or off; absent means receive'],
  ['engine.entryHints.waitMs', 'person', 'the longest a first arrival on a site waits for the site\'s map before answering', 'milliseconds, 0 to 2000; absent means 400'],
  ['engine.entryHints.signInRebuild', 'person', 'after the browser closes unexpectedly, rebuild the list of sites you may be signed in to from the site names in this browser profile\'s cookie file (site names only, never a cookie\'s value)', 'on or off; absent means off'],
  ['engine.presentation.navigationRanker', 'person', 'bundled local navigation ranking', 'off or model2vec; absent means off; requires taskLinks on'],
  ['engine.presentation.arrivalMotion', 'person', 'the human-like motion APC makes on an origin\'s first page (1 to 2 s); a bot check gets its own either way', 'on or off; absent means off'],
  ['engine.presentation.windowGrow', 'person', 'the elastic window: the browser window grows, in whole screens up to three, to show more of a page instead of scrolling (needs a tall screen)', 'off, run (at scrolls and before acts) or all (also at the finish); absent means off'],
  ['engine.replies', 'person', 'how replies are sized: full, or adaptive (on a heavy page a read gives the top of the page and a long list its first rows, each with the command that reads the rest; an eval\'s long data runs are elided)', 'full or adaptive; absent means full'],
  // STEALTHSWITCH1612 (the owner, 16 Dec 2026): the person's to turn off or on; an agent cannot (src/pure/stealth.mjs).
  ['engine.stealth', 'person', 'stealth features for new browser sessions: on (the default) or off (the stock driver, no fake graphics report, no key-by-key search typing or arrival motion, no hardened Firefox kernel)', 'on or off; absent means on'],
  // CAPTCHAVISION1712: the typed-code reader's local vision model. The person's alone; off by default; loopback only.
  ['engine.captchaVision.enabled', 'person', 'read type-the-code verification pictures with a local vision model on this computer first (otherwise tesseract, where it is installed, reads them)', 'on or off; absent means off'],
  ['engine.captchaVision.url', 'person', 'the local vision model server, an OpenAI-compatible address on this computer', 'a loopback http(s) address; absent means none'],
  ['engine.captchaVision.model', 'person', 'the local vision model\'s name on that server', 'a name; absent means default'],
  ['engine.verification.settleWaits', 'person', 'Auto: off in every mode. Choose On to keep settle waits.', 'auto, on or off; absent selects auto'],
  ['engine.fast.mode', 'person', 'Drive: Standard lets the agent drive every step; Adaptive runs routine steps with the chooser before handing back to the agent; Lean is the fast unverified mode: the chooser alone, no hand-back, its answer not checked on the page', 'standard, fast (Adaptive) or lean (Lean, fast, unverified; also turns arrival motion and settle waits off); absent means Adaptive while either key is set, else Standard'],
  ['engine.fast.url', 'person', 'the System One chooser endpoint', "an http(s) address; absent means TypeSafe with a TypeSafe key, else OpenRouter with an OpenRouter key (set it only for a proxy)"],
  ['engine.fast.model', 'person', 'the TypeSafe model name', 'a name; absent means the route\'s default'],
  ['engine.fast.handbackModel', 'person', 'the compact hand-back text model', 'a name up to 128 characters; absent means the route\'s default'],
  ['engine.agentMode.enabled', 'person', 'APC built-in Agent mode; needs an OpenRouter key or a host xAI route', 'on or off; absent means off'],
  ['engine.agentMode.model', 'person', 'the built-in agent model on the writer route', 'a name up to 128 characters; absent means not configured'],
  ['engine.proxy.enabled', 'person', 'use the browser egress proxy from the next session start', 'on or off; absent means on when a server is set'],
  ['engine.proxy.server', 'person', 'the browser egress proxy server', 'HTTP, HTTPS or SOCKS5 host:port without credentials'],
  ['engine.proxy.bypass', 'person', 'hosts that connect directly instead of through the proxy', 'comma-separated host patterns; loopback always bypasses'],
  ['engine.apcCloud.url', 'person', 'the APC Cloud server', 'an https origin; absent means https://platform.protocolis.co'],
  ['engine.apcCloud.use', 'person', 'where agents\' page commands run: this computer or APC Cloud (APC Cloud needs a saved API key)', 'local or cloud; absent means local'],
  ['engine.stateRoot', 'person', 'where engine state and profiles live', 'null or an absolute path'],
  ['engine.knowledgeRoot', 'person', 'the one place the engine keeps what it learns', 'null or an absolute path; absent means each store\'s own default'],
  // OAUTH16 (the owner, 16 Nov 2026): agents may set a provider's default account and mode, as engine.cookieBanners.
  ...[['google', 'Google'], ['microsoft', 'Microsoft'], ['github', 'GitHub']].flatMap(([provider, name]) => [
    // ACCOUNTORDER (6.3, 6.9): the default is the top of the person's sign-in order; agents set it as before, never the order.
    [`broker.oauth.${provider}.default`, 'agent', `the ${name} account sign-in offers lead with: the top of your user's sign-in order (they arrange the order in Broker › Accounts; identityStatus lists it); setting it puts that account on top and moves nothing else, null leaves no default and keeps the order`,
      `a ${provider} identityId (${provider}- and 24 hex characters, from identityStatus or a sign-in offer, including a vault login's) or null; absent means none`],
    [`broker.oauth.${provider}.mode`, 'agent', `ask: suggest the ${name} default and ask the user; use: when the user asked to log in, sign in with the default without asking (only the top account itself: when it is not offered, the next account in the order is suggested and asked)`,
      'ask or use; absent means ask'],
  ]),
  // ADDRESSSAVE (the owner, 16 Nov 2026): agents may change it, as engine.cookieBanners.
  ['broker.addressSave', 'agent', 'what the broker does with an address, email or phone the agent typed into a form once that form submits: save it into the vault (auto), save it as a pending row the person accepts (ask), or nothing (off); never a card or a bank account; applies from the next command', 'auto, ask or off; absent means auto'],
  // PASSKEYCAPTURE0108 (the owner, 28 Nov 2026): agents may change it, as broker.addressSave.
  ['broker.passkeyCapture', 'agent', 'whether the broker makes and keeps its own passkey for a site when the page offers one right after the broker signed in there (automatic), or only when an agent asks for it (on-request); the secret-transfer gate decides who must approve it, unchanged; applies from the next command', 'on-request or automatic; absent means automatic'],
  ['broker.paymentSiteCheck', 'person', 'whether a payment is refused on a lookalike, international or redirecting site', 'off (the default: the agent pays on any site) or on'],
  ['broker.agentImport', 'person', 'whether an agent may import a password export file into the vault; the secret-transfer gate decides who must approve it', 'on (the default) or off (only the person, in the app)'],
  ['broker.paymentMode', 'person', 'how a payment fill from a wallet item is approved', 'off (the agent pays, the default) or ask (one Relay approval per purchase); older: legacy, remember or pin'],
  ['broker.transferMode', 'person', 'the secret-transfer gate', 'approval, sobriety, pin or off'],
  ['broker.sobrietyPolicy', 'person', 'the secret-transfer gate', 'model, tiered or human'],
  ['broker.sobrietyEscalation', 'person', 'the secret-transfer gate', 'model, human, model-or-human or none'],
  ['broker.siteBinding', 'person', 'which sites a saved entry may fill', 'true or false'],
  ['broker.pinSalt', 'person', 'Terminal PIN approval', 'configured or not configured'],
  ['broker.pinHash', 'person', 'Terminal PIN approval', 'configured or not configured'],
  ['vault.binding', 'person', 'which vault APC uses', 'managed by the person in the vault controls'],
  ['vault.keychainEnrollment', 'person', 'the vault itself', 'enrolled or not enrolled'],
  ['vault.autoLock', 'person', 'the vault itself', 'managed by the person in the vault controls'],
  ['schema', 'person', 'settings format, not an agent preference', 'apc-settings.v1'],
  ['replay.schema', 'person', 'replay format, not an agent preference', 'apc-replay.v1'],
  ['engine.taskDone.checkedFinish', 'person', 'retired compatibility field; not approved for agent changes', 'legacy off or on; ignored on load'],
  ['broker.pinEnabled', 'person', 'legacy Terminal PIN approval', 'legacy true or false'],
  ['broker.classifier', 'person', 'retired secret-transfer classifier', 'legacy off or local; ignored on load'],
];
const defaults = { 'engine.siteKnowledge.remember': 'true', 'engine.siteKnowledge.use': 'true', 'engine.signIn.person': 'agent', 'engine.signIn.rememberDevice': 'true', 'engine.handoff': 'off', 'engine.stealth': 'on', 'engine.captchaVision.enabled': 'off', 'engine.taskDone.items': 'full', 'engine.cookieBanners': 'agent', 'engine.cardFill': 'auto',
  'engine.browser.hostGraphics': 'fake', 'engine.browser.searchTyping': 'off', 'engine.browser.webrtcPolicy': 'proxied',
  'engine.challenge.person': 'off', 'engine.challenge.autoSolve': 'on', 'engine.accountLane.eval': 'on', 'engine.presentation.taskLinks': 'on', 'engine.entryHints.enabled': 'on', 'engine.entryHints.outside': 'public', 'engine.entryHints.landing': ENTRY_HINTS_DEFAULTS.landing, 'engine.entryHints.probe': 'on', 'engine.entryHints.shared': 'receive', 'engine.entryHints.waitMs': '400', 'engine.entryHints.signInRebuild': 'off', 'engine.presentation.navigationRanker': 'off', 'engine.presentation.arrivalMotion': 'off', 'engine.presentation.windowGrow': WINDOW_GROW_DEFAULT, 'engine.verification.settleWaits': 'auto', 'engine.replies': 'full', 'engine.fast.mode': 'standard', 'engine.agentMode.enabled': 'off', 'broker.sobrietyPolicy': 'tiered', 'broker.sobrietyEscalation': 'human',
  'broker.paymentMode': 'off', 'broker.paymentSiteCheck': 'off', 'broker.agentImport': 'on', 'broker.transferMode': 'sobriety', 'broker.siteBinding': 'false', 'engine.siteRouter.enabled': 'off', 'engine.autoMap.enabled': 'off',
  'broker.oauth.google.mode': 'ask', 'broker.oauth.microsoft.mode': 'ask', 'broker.oauth.github.mode': 'ask', 'broker.addressSave': 'auto', 'broker.passkeyCapture': 'automatic', 'replay.mode': 'on-request', 'replay.schema': APC_REPLAY_SCHEMA };
const read = (settings, key) => key.split('.').reduce((value, part) => value?.[part], settings);
function words(key, value) {
  if (key.startsWith('vault.')) return 'managed in vault controls; not inspected';
  if (['broker.pinSalt', 'broker.pinHash'].includes(key)) return value == null ? 'not configured' : 'configured';
  if (key === 'engine.claimIdleMs') return durationWords(value ?? 300_000);
  if (['engine.idleTimeoutMs', 'engine.closeAfterMs'].includes(key)) return durationWords(value);
  if (key === 'siteAccounts') return `${value?.length ?? 0} remembered account choices`;
  if (key === 'engine.challenge.methods') return value.join(', ');
  if (key === 'engine.sites') return value?.length ? value.map(row => `${row.origin}: ${[
    row.idle !== undefined ? `idle ${durationWords(row.idle)}` : null,
    row.closeAfter !== undefined ? `close after ${durationWords(row.closeAfter)}` : null,
  ].filter(Boolean).join(', ')}`).join('; ') : 'no site rules';
  if (key === 'engine.keepAwakeExcept') return value?.length ? value.join(', ') : 'no exceptions';
  if (value === undefined) return defaults[key] ?? 'not configured';
  if (value === null) return 'not configured';
  if (typeof value === 'object') return Object.entries(value).map(([k, v]) => `${k}: ${v ?? 'not declared'}`).join('; ');
  return String(value);
}
export function settingsCatalogue(settings, options = {}) {
  const policy = challengePolicy(settings.engine?.challenge);
  return entries.map(([key, who, why, choices]) => {
    const field = key.slice('engine.challenge.'.length);
    const value = key === 'engine.siteRouter.enabled' ? options.siteRouter?.enabled ?? 'off'
      : key === 'engine.autoMap.enabled' ? options.autoMap?.enabled ?? 'off'
      : key === 'engine.challenge' ? policy
      : key.startsWith('engine.challenge.') && Object.hasOwn(policy, field) ? policy[field] : read(settings, key);
    return { key, who, why, value: key === 'engine.challenge.person' && settings.engine?.challenge?.enabled !== undefined
      ? 'legacy setting; see verification help fields' : words(key, value), choices };
  });
}
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const refusal = (code, key, why) => ({ ok: false, code, key, error: why,
  ...(code === 'settings_person_only' ? { why, remedy: PERSON_REMEDY } : {}) });
export function applyAgentChange(settings, change, { now } = {}) {
  const next = structuredClone(settings), touched = new Set();
  const assign = (key, value) => {
    const parts = key.split('.'); let target = next;
    for (const part of parts.slice(0, -1)) target = target[part] ??= {};
    target[parts.at(-1)] = value; touched.add(key);
  };
  try {
    if (!record(change)) throw new Error('settings change must be an object');
    if (change.set !== undefined) {
      if (!record(change.set)) throw new Error('set must be an object of setting keys');
      for (const [key, raw] of Object.entries(change.set)) {
        const entry = entries.find(row => row[0] === key);
        if (!entry) return refusal('settings_unknown', key, `unknown setting: ${key}`);
        if (entry[1] === 'person') return refusal('settings_person_only', key, entry[2]);
        if (key === 'siteAccounts') return refusal('settings_person_only', key, 'remembering an account stays in sign-in flows; use forgetAccount to clear it');
        if (key === 'replay.mode' && next.replay === undefined) next.replay = { schema: APC_REPLAY_SCHEMA, mode: 'on-request' };
        let value = raw;
        if (['engine.idleTimeoutMs', 'engine.closeAfterMs'].includes(key)) value = parseDuration(raw, { idle: key === 'engine.idleTimeoutMs' });
        if (key === 'engine.sites' && Array.isArray(raw)) value = raw.map(row => ({ ...row,
          ...(row.idle !== undefined ? { idle: parseDuration(row.idle, { idle: true, max: Number.MAX_SAFE_INTEGER }) ?? 'keep' } : {}),
          ...(row.closeAfter !== undefined ? { closeAfter: parseDuration(row.closeAfter) } : {}),
        }));
        assign(key, value);
      }
    }
    if (Object.hasOwn(change, 'site')) {
      if (change.set && Object.hasOwn(change.set, 'engine.sites')) throw new Error('use site or set engine.sites, not both');
      const origin = normalizeSiteOrigin(change.site);
      if (change.remove !== undefined && change.remove !== true) throw new Error('remove must be true');
      if (change.remove === true && (change.idle !== undefined || change.closeAfter !== undefined)) throw new Error('remove cannot be combined with a site limit');
      const rows = next.engine.sites ?? [], row = { ...(rows.find(row => row.origin === origin) ?? { origin }) };
      if (change.remove !== true) {
        if (change.idle === undefined && change.closeAfter === undefined) throw new Error('site needs idle, closeAfter or remove:true');
        if (change.idle !== undefined) row.idle = parseDuration(change.idle, { idle: true, max: Number.MAX_SAFE_INTEGER }) ?? 'keep';
        if (change.closeAfter !== undefined) row.closeAfter = parseDuration(change.closeAfter);
      }
      assign('engine.sites', [...rows.filter(row => row.origin !== origin), ...(change.remove === true ? [] : [row])]);
    } else if (['idle', 'closeAfter', 'remove'].some(key => Object.hasOwn(change, key))) throw new Error('site is required for a site rule');
    if (Object.hasOwn(change, 'forgetAccount')) {
      const forget = change.forgetAccount;
      if (!record(forget) || Object.keys(forget).some(key => !['site', 'provider'].includes(key))) throw new Error('forgetAccount takes site and provider');
      const origin = normalizeSiteOrigin(forget.site);
      if (!['google', 'microsoft', 'github', 'apple'].includes(forget.provider)) throw new Error('unknown site account provider: ' + forget.provider);
      assign('siteAccounts', next.siteAccounts.filter(row => row.origin !== origin || row.provider !== forget.provider));
    }
    const { replay, ...apc } = next;
    // Validation normalizes agent-controlled values but must never migrate person fields.
    const valid = validatedSettings(apc);
    if (replay !== undefined) validatedReplaySettings(replay);
    for (const key of touched) if (key !== 'replay.mode') assign(key, read(valid, key));
    Object.assign(next, compactSettings(next));
    return { ok: true, next, changed: [...touched].filter(key => JSON.stringify(read(settings, key)) !== JSON.stringify(read(next, key)))
      .map(key => ({ key, from: words(key, read(settings, key)), to: words(key, read(next, key)) })) };
  } catch (error) { return refusal('settings_invalid', undefined, error.message); }
}
