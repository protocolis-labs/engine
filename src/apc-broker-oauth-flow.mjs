import { releaseBrokerValue } from './apc-broker-value-release.mjs';
// Direct human Broker connection. Only this TUI controller can explicitly
// open the separate sign-in helper; the agent bridge remains headless.
import { openBrokerSignInWindow } from './apc-broker-signin-window.mjs';
import { randomUUID } from 'node:crypto';
import { ensureDiscoverySaved, linkedProfileMetadata, profileKind } from './apc-provider-account.mjs';
import { createIdentityBrokerBridge, loginAddresses, loginProvider, loginServes } from './apc-identity-broker-bridge.mjs';
import { forgetAccountsInOrder, loadApcSettings, replaceAccountInOrder } from './apc-settings.mjs';
import { identityKernelRequest, readIdentityKernelStatus } from './apc-identity-kernel.mjs';
import { identityIdForAccount, providerForOrigin, OAUTH_PROVIDER_DESCRIPTORS } from './apc-broker-identities.mjs';
import { confirmTransfer as defaultConfirmTransfer } from './apc-broker-confirm.mjs';
import { PROVIDER_EVIDENCE, exactAccountEvidence as selectedAccountEvidence, providerSignInUrl } from './apc-provider-evidence.mjs';
import { brokerDisplaySite } from './apc-broker-site.mjs';

export const BROKER_OAUTH_PROVIDERS = Object.freeze(Object.values(OAUTH_PROVIDER_DESCRIPTORS)
  .map(({ id, label, origin }) => Object.freeze({ id, label, origin })));

// Conservative positive markers at the account application's own origin.
// A changed provider page pauses verification; it never creates a badge merely
// because navigation ended or an account profile exists.
const DESTINATIONS = PROVIDER_EVIDENCE;
const field = (vault, entry, label) => entry.fields.some(row => row.label === label)
  ? releaseBrokerValue(vault, entry.id, label) : null;
const normalized = value => `${value ?? ''}`.trim().toLowerCase();
class FlowError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
const fail = (code, message) => { throw new FlowError(code, message); };
const safeError = error => error instanceof FlowError ? error
  : new FlowError(typeof error?.code === 'string' && /^[a-z_]{1,80}$/u.test(error.code)
    ? error.code : 'broker_oauth_operation_failed', 'Account operation failed. Check the current status before retrying.');
const providerFor = id => {
  const provider = BROKER_OAUTH_PROVIDERS.find(row => row.id === id);
  if (!provider) fail('broker_oauth_provider_invalid', 'Choose an account provider.');
  return provider;
};

export function createBrokerOAuthFlow({ getVault, stateRoot, confirmTransfer = defaultConfirmTransfer,
  kernelRequest = identityKernelRequest, kernelStatus = readIdentityKernelStatus, settingsOptions = {},
  accountSaveOptions, destinations = DESTINATIONS, openSignInWindow = openBrokerSignInWindow } = {}) {
  const request = (command, options = {}) => kernelRequest(command, { ...options, ...(stateRoot ? { stateRoot } : {}) });
  const status = () => kernelStatus(stateRoot ? { stateRoot } : {});
  const targetsFor = provider => {
    const targets = destinations[provider];
    return Array.isArray(targets) ? targets : targets ? [targets] : [];
  };
  const bridge = createIdentityBrokerBridge({ getVault, confirmTransfer, kernelRequest: request,
    kernelStatus: status, settingsOptions });
  // OAUTHACCT (the owner, 16 Nov 2026): with site binding OFF (the default) a saved login is a provider's account by who it
  // is, not by a saved site: the person's choice links it, and its address names the account. ON: exactly as before.
  const siteBindingOn = () => loadApcSettings(settingsOptions).broker.siteBinding === true;
  const loginName = (vault, login, bindingOn) => field(vault, login, 'UserName')
    || (bindingOn ? null : loginAddresses(vault, login)[0]?.address ?? null);
  const listeners = new Set(), unsaved = new Set(), windows = new Map(), openingWindows = new Set();
  const evidenceTargets = new Map();
  let state = Object.freeze({ phase: 'idle' }), generation = 0, disposed = false, active = null;
  const emit = next => {
    if (disposed) return state;
    state = Object.freeze({ ...next });
    for (const listener of listeners) { try { listener(state); } catch { /* a view cannot break the operation */ } }
    return state;
  };
  const vaultOpen = (write = false) => {
    const vault = getVault?.();
    if (!vault?.isOpen) fail('broker_locked', 'Unlock Broker to connect an account.');
    if (write && vault.readOnly) fail('broker_read_only', 'This vault is read-only. Account details were not changed.');
    return vault;
  };
  const accountFor = ({ accountId, provider }) => {
    const vault = vaultOpen();
    const entry = vault.entriesByType('oauth-profile').find(row => row.id === accountId);
    const actualProvider = entry && providerForOrigin(entry.origin);
    if (!entry || !actualProvider || (provider && provider !== actualProvider)) {
      fail('identity_account_mismatch', 'Choose the exact saved OAuth account.');
    }
    if (unsaved.has(accountId)) fail('broker_oauth_not_saved', 'The account was not saved. Unlock the vault again before connecting.');
    return { accountId, provider: actualProvider, identityId: identityIdForAccount(actualProvider, accountId), label: entry.title };
  };
  const begin = (account, phase) => {
    if (disposed) fail('broker_oauth_disposed', 'This account view is closed.');
    if (active && active.accountId === account.accountId) fail('identity_login_in_progress', 'This account operation is still running.');
    const token = { generation: ++generation, accountId: account.accountId };
    active = token;
    if (phase !== null || state.accountId !== account.accountId) emit({ ...account, phase: phase ?? 'connecting' });
    return token;
  };
  const current = token => !disposed && token.generation === generation && getVault?.()?.isOpen;
  const end = token => { if (active === token) active = null; };
  const reduce = (account, reply) => {
    const row = reply?.identity;
    if (reply?.ok === false) return { ...account, phase: 'error', code: reply.error?.code ?? reply.code,
      message: 'The account operation could not complete. Check its status before retrying.' };
    if (row && (row.id !== account.identityId || row.accountId !== account.accountId)) {
      fail('identity_account_mismatch', 'The reply belongs to another account.');
    }
    const target = targetsFor(account.provider).find(item => item.expectedAuthenticated.origin === row?.lastOrigin);
    const info = { ...account, origin: row?.lastOrigin ?? null, verifiedAt: row?.lastVerifiedAt ?? null,
      ...(target?.accountKind ? { accountKind: target.accountKind } : {}) };
    if (reply?.authenticated === true && row?.state === 'authenticated'
      && Number.isFinite(Date.parse(row.lastVerifiedAt))
      && target) {
      // GOOGLESIGNIN1212 part 1: Done also says whether the session was saved; set up = verified AND saved.
      const saving = reply.sessionSaved === undefined ? {} : { sessionSaved: reply.sessionSaved === true, setUp: reply.setUp === true };
      return { ...info, phase: 'verified', message: reply.sessionSaved === false
        ? 'Sign-in verified, but its session could not be saved; a restart may ask for sign-in again.' : 'Sign-in verified.',
      ...saving, ...(reply.sessionSaved === false ? { code: 'session_not_saved' } : {}) };
    }
    if (reply?.blocked || row?.state === 'blocked') return { ...info, phase: 'blocked', message: 'The provider rejected sign-in. No verification was completed.' };
    const step = reply?.humanStep;
    if (step) {
      if (step.identityId !== account.identityId) fail('identity_account_mismatch', 'The verification step belongs to another account.');
      const humanStep = Object.freeze({ id: step.id, identityId: step.identityId, kind: step.kind,
        direction: step.direction, origin: step.origin, expiresAt: step.expiresAt, status: step.status,
        canSubmitCode: step.canSubmitCode === true,
        ...(/^\d{1,3}$/u.test(step.number ?? '') ? { number: step.number } : {}) });
      const messages = { number_match: humanStep.number ? 'Select this number on your device.' : 'A number match is required, but the target could not be read. Do not guess.',
        enter_code: humanStep.canSubmitCode ? 'Enter the current verification code.' : 'This code form needs attention; no code will be sent automatically.',
        approve_on_device: 'Approve the sign-in on your device, then check again.',
        consent: 'The provider is asking for permission. Review it before granting access.', verify: 'Complete the provider verification, then check again.' };
      return { ...info, phase: ['consent', 'verify'].includes(step.kind) ? 'attention' : 'waiting', humanStep,
        message: messages[step.kind] ?? 'The provider needs your attention.' };
    }
    return { ...info, phase: reply?.running === false || reply?.page === null ? 'saved' : 'attention',
      message: reply?.running === false || reply?.page === null ? 'Account saved. Connect when ready.' : 'Sign-in has not been verified. Check the current status before continuing.' };
  };
  const run = async (account, phase, work) => {
    const token = begin(account, phase);
    try {
      const reply = await work();
      return current(token) ? emit(reduce(account, reply)) : state;
    } catch (error) {
      const safe = safeError(error);
      if (current(token)) emit({ ...account, phase: 'error', code: safe.code, message: safe.message });
      throw safe;
    } finally { end(token); }
  };

  async function saveAccount(input) {
    const vault = vaultOpen(true), provider = providerFor(input.provider);
    const label = `${input.label ?? ''}`.trim();
    if (label.length > 128) fail('broker_input_invalid', 'Account labels must be at most 128 characters.');
    let login = null, username = input.username, password = input.password;
    if (input.credentialEntryId) {
      login = vault.list().entries.find(row => row.id === input.credentialEntryId);
      const bindingOn = siteBindingOn();
      if (!login || ![null, 'login', 'signup-pending'].includes(login.type) || (bindingOn ? providerForOrigin(login.origin) !== provider.id
        : !loginServes(vault, login, provider.id, { chosen: true }))) {
        fail('identity_account_mismatch', 'Choose a saved login for this provider.');
      }
      if (input.username || input.password) fail('broker_input_invalid', 'Choose saved credentials or new credentials, not both.');
      username = loginName(vault, login, bindingOn);
    }
    // GOOGLESIGNIN1212 (the owner's rule; the Verifier's hold 1): an account is set up with its NAME alone; a password is
    // optional (the sign-in asks the person for it, or for the code). A password given is saved as before.
    if (typeof username !== 'string' || !username.trim() || username.length > 512
      || (!login && password !== undefined && password !== '' && (typeof password !== 'string' || password.length > 8192))) {
      fail('broker_input_invalid', 'Enter an account name (a password is optional), or choose a saved login.');
    }
    const withPassword = !login && typeof password === 'string' && password !== '';
    username = username.trim();
    const duplicate = vault.entriesByType('oauth-profile').find(row => providerForOrigin(row.origin) === provider.id
      && (normalized(field(vault, row, 'account')) === normalized(username)
        || (login && field(vault, row, 'credential entry') === login.id)));
    if (duplicate) fail('broker_oauth_account_exists', 'This account is already saved. Select its OAuth profile to connect.');
    if (!login && vault.list().entries.some(row => [null, 'login', 'signup-pending'].includes(row.type)
      && providerForOrigin(row.origin) === provider.id
      && normalized(field(vault, row, 'UserName')) === normalized(username))) {
      fail('broker_oauth_login_exists', 'A login for this account already exists. Choose its saved login instead.');
    }
    const token = begin({ provider: provider.id }, 'saving');
    let profile;
    try {
      const title = (label || `${provider.label} - ${username}`).slice(0, 128);
      const folder = `Identities/OAuth/${provider.label}`;
      if (!login && withPassword) login = vault.createEntry({ type: 'login', title, origin: provider.origin, folder, username, password }).entry;
      profile = vault.createEntry({ type: 'oauth-profile', title, origin: provider.origin, folder, fields: [
        { label: 'provider', value: provider.id, secret: false }, { label: 'account', value: username, secret: false },
        ...(login ? [{ label: 'credential entry', value: login.id, secret: false }] : []),
      ] }).entry;
      unsaved.add(profile.id);
      // One atomic KDBX save commits both linked records before any browser work.
      await vault.save(accountSaveOptions);
      unsaved.delete(profile.id);
      const result = { ok: true, accountId: profile.id, identityId: identityIdForAccount(provider.id, profile.id),
        credentialEntryId: login?.id ?? null, provider: provider.id };
      // ACCOUNTORDER 6.2: a saved login set up as this account keeps its place in the order (best effort: while the
      // vault is open its link already resolves it in place).
      if (input.credentialEntryId) {
        try { if (login) replaceAccountInOrder({ provider: provider.id, from: identityIdForAccount(provider.id, login.id), to: result.identityId }, settingsOptions); }
        catch { /* the link resolves it */ }
      }
      if (current(token)) emit({ ...result, label: title, phase: 'saved', message: 'Account saved. Connect when ready.' });
      return result;
    } catch (error) {
      const safe = safeError(error);
      if (current(token)) emit({ phase: 'error', provider: provider.id, code: safe.code,
        message: profile ? 'The account was not saved. Unlock the vault again before connecting.' : safe.message });
      throw safe;
    } finally { username = null; password = null; end(token); }
  }
  function listLogins(provider) {
    providerFor(provider);
    const vault = vaultOpen(), bindingOn = siteBindingOn();
    return vault.list().entries.filter(row => [null, 'login', 'signup-pending'].includes(row.type)
      && (bindingOn ? providerForOrigin(row.origin) === provider : loginProvider(vault, row)?.provider === provider)
      && row.fields.some(item => item.label === 'Password'))
      .map(({ id, title, usernameMasked, origin }) => ({ id, title, usernameMasked, origin: brokerDisplaySite(origin) }));
  }
  function windowState(account) {
    return { ...account, phase: 'window_open', message: 'Finish signing in in the APC sign-in window, then choose Done and check sign-in here.' };
  }
  function accountName(account) {
    const vault = vaultOpen();
    const profile = vault.entriesByType('oauth-profile').find(row => row.id === account.accountId);
    const loginId = field(vault, profile, 'credential entry');
    const bindingOn = siteBindingOn();
    // GOOGLESIGNIN1212 (the Advisor's ship blocker (a)): the account's NAME is resolved apart from password eligibility:
    // a linked login that is not this provider's password still names the account (binding OFF), so Connect works.
    const login = vault.list().entries.find(row => row.id === loginId && (bindingOn ? providerForOrigin(row.origin) === account.provider : true));
    const username = field(vault, profile, 'account') || (login && loginName(vault, login, bindingOn));
    if (typeof username !== 'string' || !username.trim()) fail('identity_account_missing', 'This profile needs its saved account name before verification.');
    return username.trim();
  }
  function exactAccountEvidence(account, destination) {
    return selectedAccountEvidence(account.provider, accountName(account), destination);
  }
  function challengeDestination(account, pending) {
    // Observe reports the active challenge even when its evidence predicate
    // belongs to another account destination. Use that provider's challenge
    // origin to select the concrete Microsoft account application.
    const kind = account.provider === 'microsoft' ? ({
      [OAUTH_PROVIDER_DESCRIPTORS.microsoft.loginOrigins[1]]: 'personal',
      [OAUTH_PROVIDER_DESCRIPTORS.microsoft.origin]: 'work_school',
    })[pending?.origin] : null;
    return targetsFor(account.provider).find(target => kind && target.accountKind === kind)
      ?? evidenceTargets.get(account.accountId) ?? targetsFor(account.provider)[0];
  }

  // OAUTHACCT part 2 (the owner, 16 Nov 2026): Unlink account. An account that is only an ALIAS of a saved login (it links
  // one and holds no secret of its own) leaves the Accounts tab: its entry goes to the Recycle Bin, as any delete does.
  // The login, its password and everything else in the vault stay. An account holding a secret of its own is not unlinked.
  const OWN_SECRETS = ['Password', 'client secret', 'refresh token'];
  async function unlinkAccount(input) {
    const vault = vaultOpen(true);
    const profile = vault.entriesByType('oauth-profile').find(row => row.id === input?.accountId);
    if (!profile) fail('identity_account_mismatch', 'Choose the exact saved OAuth account.');
    const loginId = field(vault, profile, 'credential entry');
    const holds = profile.fields.some(row => (row.protected === true || OWN_SECRETS.includes(row.label))
      && !vault.fieldIsEmpty(profile.id, row.label));
    if (!loginId || holds) fail('broker_oauth_not_alias', 'This account holds a secret of its own, so it is not only a link to a saved login.');
    if (active?.accountId === profile.id || windows.has(profile.id)) fail('identity_login_in_progress', 'This account operation is still running.');
    vault.removeEntry(profile.id);
    await vault.save();
    // ACCOUNTORDER 6.1 point 3: the account leaves the order; if it was the default there is no default.
    try { const provider = providerForOrigin(profile.origin); if (provider) forgetAccountsInOrder([identityIdForAccount(provider, profile.id)], settingsOptions); }
    catch { /* offers skip an account that is gone */ }
    if (state.accountId === profile.id) emit({ phase: 'idle' });
    return { ok: true, accountId: profile.id, credentialEntryId: loginId };
  }

  async function connect(input) {
    const account = accountFor(input), destination = targetsFor(account.provider)[0];
    if (!destination) fail('broker_oauth_provider_invalid', 'This provider has no connection target.');
    if (active?.accountId === account.accountId) fail('identity_login_in_progress', 'This account operation is still running.');
    if (windows.has(account.accountId)) return emit(windowState(account));
    const token = begin(account, 'connecting');
    try {
      // Registration is metadata only. No credential read/fill or automatic
      // provider action is performed by the human window pathway.
      const entry = vaultOpen().entriesByType('oauth-profile').find(row => row.id === account.accountId);
      await ensureDiscoverySaved(vaultOpen(), entry);
      const registered = await request({ op: 'register', identityId: account.identityId,
        provider: account.provider, accountId: account.accountId, label: account.label,
        profileKind: profileKind(vaultOpen(), entry),
        ...linkedProfileMetadata(vaultOpen(), entry) });
      if (registered?.ok === false) fail(registered.error?.code ?? 'identity_operation_failed', 'The account could not be registered.');
      if (!current(token)) return state;
      evidenceTargets.set(account.accountId, destination);
      const holder = { handle: null, expected: exactAccountEvidence(account, destination) };
      windows.set(account.accountId, holder);
      const opening = openSignInWindow({ request, identityId: account.identityId,
        url: destinations === DESTINATIONS && account.provider === 'microsoft' ? providerSignInUrl(account.provider) : destination.url,
        onClosed() {
          if (windows.get(account.accountId) !== holder) return;
          windows.delete(account.accountId);
          if (!disposed && state.accountId === account.accountId) emit({ ...account, phase: 'attention',
            message: 'The sign-in window closed before verification. Its profile was preserved; sign-in has not been verified.' });
        } });
      openingWindows.add(opening);
      try { holder.handle = await opening; } finally { openingWindows.delete(opening); }
      if (holder.handle.isClosed?.() || windows.get(account.accountId) !== holder) return state;
      if (!current(token)) {
        await holder.handle.close();
        if (windows.get(account.accountId) === holder) windows.delete(account.accountId);
        return state;
      }
      return emit(windowState(account));
    } catch (error) {
      const holder = windows.get(account.accountId);
      if (holder && error?.windowHandle) holder.handle = error.windowHandle;
      if (!holder?.handle) windows.delete(account.accountId);
      const safe = safeError(error);
      if (current(token)) emit({ ...account, phase: holder?.handle ? 'window_open' : 'error', code: safe.code,
        message: holder?.handle ? 'The window needs attention. You can close it here, or finish signing in and check again.' : safe.message });
      throw safe;
    } finally { end(token); }
  }
  async function finishWindow(input) {
    const account = accountFor(input), holder = windows.get(account.accountId);
    if (!holder?.handle) fail('broker_window_missing', 'Open this account’s sign-in window first.');
    return run(account, 'connecting', async () => {
      const closed = await holder.handle.close();
      windows.delete(account.accountId);
      if (closed.interrupted) return { ok: true, running: false, page: null };
      if (holder.expected === null) return { ok: true, authenticated: false, running: true };
      // The window cannot award a badge. Reopen under the unchanged headless
      // engine, navigate to the provider account page, and verify this account.
      let reply = { ok: true, authenticated: false, running: true };
      for (const destination of targetsFor(account.provider)) {
        const expectedAuthenticated = exactAccountEvidence(account, destination);
        if (expectedAuthenticated === null) continue;
        evidenceTargets.set(account.accountId, destination);
        reply = await request({ op: 'login', identityId: account.identityId,
          url: destination.url, navigate: true, steps: [], expectedAuthenticated,
          requestId: randomUUID(), timeoutMs: 45_000 }, { timeoutMs: 120_000 });
        if (reply?.authenticated === true || reply?.humanStep || reply?.blocked || reply?.ok === false) break;
      }
      // GOOGLESIGNIN1212 part 1 / T7: a set-up is the selected account verified in its own profile AND its session saved
      // before this reply; the two are reported apart, and a failed save is no successful set-up.
      // The kernel's login saves the session itself; only when THAT save failed (ok:false, session_not_saved, still
      // authenticated) is it tried once more here. One honest outcome either way (the a reviewer advisor's review 1, finding 5).
      if (reply?.authenticated === true) {
        let sessionSaved = reply.code !== 'session_not_saved';
        if (!sessionSaved) {
          const saved = await request({ op: 'checkpoint', identityId: account.identityId, save: true }, { timeoutMs: 30_000 }).catch(() => null);
          sessionSaved = saved?.sessionSaved === true;
        }
        const { code: _code, error: _error, next: _next, ...verified } = reply;
        reply = { ...verified, ok: true, sessionSaved, setUp: sessionSaved, ...(sessionSaved ? {} : { code: 'session_not_saved' }) };
      }
      return reply;
    });
  }
  async function cancelWindow(input) {
    const account = accountFor(input), holder = windows.get(account.accountId);
    if (!holder?.handle) fail('broker_window_missing', 'There is no sign-in window for this account.');
    return run(account, 'connecting', async () => {
      await holder.handle.close();
      windows.delete(account.accountId);
      return { ok: true, running: false, page: null };
    });
  }
  async function observe(input) {
    const account = accountFor(input);
    if (active?.accountId === account.accountId) fail('identity_login_in_progress', 'This account operation is still running.');
    if (windows.has(account.accountId)) return emit(windowState(account));
    return run(account, null, async () => {
      const runtime = await status(), row = runtime.identities?.find(item => item.id === account.identityId);
      if (!runtime.online || !row || row.browser !== 'running') return { ok: true, running: false, page: null, identity: row };
      let reply = { ok: true, authenticated: false, running: true };
      for (const destination of targetsFor(account.provider)) {
        const expectedAuthenticated = exactAccountEvidence(account, destination);
        if (expectedAuthenticated === null) continue;
        evidenceTargets.set(account.accountId, destination);
        reply = await request({ op: 'observe', identityId: account.identityId, expectedAuthenticated }, { timeoutMs: 30_000 });
        if (reply?.authenticated === true || reply?.humanStep || reply?.blocked || reply?.ok === false) break;
      }
      // GOOGLESIGNIN1212 part 1 / T7: a set-up is the selected account verified in its own profile AND its session saved
      // before this reply; the two are reported apart, and a failed save is no successful set-up.
      // The kernel's login saves the session itself; only when THAT save failed (ok:false, session_not_saved, still
      // authenticated) is it tried once more here. One honest outcome either way (the a reviewer advisor's review 1, finding 5).
      if (reply?.authenticated === true) {
        let sessionSaved = reply.code !== 'session_not_saved';
        if (!sessionSaved) {
          const saved = await request({ op: 'checkpoint', identityId: account.identityId, save: true }, { timeoutMs: 30_000 }).catch(() => null);
          sessionSaved = saved?.sessionSaved === true;
        }
        const { code: _code, error: _error, next: _next, ...verified } = reply;
        reply = { ...verified, ok: true, sessionSaved, setUp: sessionSaved, ...(sessionSaved ? {} : { code: 'session_not_saved' }) };
      }
      return reply;
    });
  }
  async function submitCode(input) {
    const account = accountFor(input), pending = state.humanStep;
    if (state.accountId !== account.accountId || !pending || pending.id !== input.challengeId || !pending.canSubmitCode
      || pending.kind !== 'enter_code' || pending.status !== 'waiting'
      || !Number.isFinite(Date.parse(pending.expiresAt)) || Date.parse(pending.expiresAt) <= Date.now()) {
      fail('identity_challenge_stale', 'Check the current verification step before entering a code.');
    }
    if (typeof input.code !== 'string' || !/^\d{4,10}$/u.test(input.code)) fail('identity_challenge_invalid', 'Enter the current verification digits.');
    let code = input.code;
    try { return await run(account, 'connecting', () => bridge.respondToChallenge({ identityId: account.identityId,
      challengeId: pending.id, code, requestId: randomUUID(), expectedAuthenticated: exactAccountEvidence(account, challengeDestination(account, pending)) })); }
    finally { code = null; }
  }
  return Object.freeze({ saveAccount, unlinkAccount, listLogins, connect, observe, submitCode, finishWindow, cancelWindow,
    getState: () => state,
    subscribe(listener) { if (disposed) return () => {}; listeners.add(listener); return () => listeners.delete(listener); },
    dispose() {
      disposed = true; generation += 1; listeners.clear(); state = Object.freeze({ phase: 'idle' });
      return Promise.allSettled([
        ...[...windows].map(async ([id, holder]) => {
          if (!holder.handle) return;
          await holder.handle.close();
          if (windows.get(id) === holder) windows.delete(id);
        }),
        ...[...openingWindows].map(opening => opening.then(handle => handle.close(), error => error?.windowHandle?.close())),
      ]); // Failed handles stay available for a later cleanup attempt.
    },
  });
}
