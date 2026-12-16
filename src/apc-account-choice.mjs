// Account choice is metadata only. No browser is started and no credential is
// read while deciding whether the agent must ask the person to choose.
const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };
const normalized = value => typeof value === 'string' ? value.trim().toLocaleLowerCase('en-US') : '';

export function chooseSiteAccount(accounts, { provider = null, accountId = null, account = null,
  rememberedAccountId = null, useDifferentAccount = false, siteOrigin = null,
  accountNameFor = row => row.account } = {}) {
  if (accountId !== null && accountId !== undefined
    && (typeof accountId !== 'string' || !accountId.length || accountId.length > 512 || /\s/u.test(accountId))) {
    fail('broker_oauth_account_invalid', 'An explicit account requires its saved account ID.');
  }
  if (account !== null && account !== undefined
    && (typeof account !== 'string' || !account.trim() || account.length > 512)) {
    fail('broker_oauth_account_invalid', 'An explicit account name must be nonempty.');
  }
  const eligible = accounts.filter(row => !provider || row.provider === provider);
  const choice = reason => ({ ok: false, code: 'account_choice_required', reason, provider, siteOrigin,
    rememberedAccountId, accounts: eligible.map(row => ({ accountId: row.accountId, provider: row.provider,
      label: row.label, ...(row.account ? { account: row.account } : {}) })) });
  if (accountId) {
    const selected = eligible.find(row => row.accountId === accountId);
    if (!selected) fail('broker_oauth_account_absent', 'The named account does not exist for this provider.');
    if (account && ![selected.label, accountNameFor(selected)].some(value => normalized(value) === normalized(account))) {
      fail('identity_account_mismatch', 'The account name and account ID identify different accounts.');
    }
    return { ok: true, selected, reason: 'explicit_account' };
  }
  if (account) {
    const named = eligible.filter(row => [row.label, accountNameFor(row)].some(value => normalized(value) === normalized(account)));
    if (named.length === 0) fail('broker_oauth_account_absent', 'No account matches that name; choose a saved account.');
    if (named.length !== 1) return choice('ambiguous_account_name');
    return { ok: true, selected: named[0], reason: 'explicit_account' };
  }
  if (eligible.length === 0) fail('broker_oauth_account_absent', 'No saved account for this provider.');
  if (useDifferentAccount) return choice('different_account_requested');
  if (rememberedAccountId) {
    const selected = eligible.find(row => row.accountId === rememberedAccountId);
    if (selected) return { ok: true, selected, reason: 'site_default' };
    return choice('remembered_account_absent');
  }
  if (eligible.length !== 1) return choice('multiple_accounts');
  return { ok: true, selected: eligible[0], reason: 'only_account' };
}
