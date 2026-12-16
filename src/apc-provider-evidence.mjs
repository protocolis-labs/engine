// One conservative provider-account evidence table for the kernel, bridge and
// human sign-in controller. An account application's signed-in control alone
// never verifies a different saved account.
import { OAUTH_PROVIDER_DESCRIPTORS, oauthOriginOf } from './apc-broker-identities.mjs';

// Account applications use the descriptor's provider domain. A continuation
// home may be elsewhere, so it cannot supply an account application's domain.
const accountOrigin = (provider, subdomain) => {
  const descriptor = OAUTH_PROVIDER_DESCRIPTORS[provider];
  const url = new URL(descriptor.home);
  if (subdomain) {
    const domain = descriptor.domains.find(domain => domain.split('.')[0] === provider);
    if (!domain) throw new TypeError(`Missing account domain for provider ${provider}`);
    url.hostname = `${subdomain}.${domain}`;
  }
  return url.origin;
};
const destination = (url, accountKind, selector) => Object.freeze({
  url, accountKind, expectedAuthenticated: Object.freeze({ origin: new URL(url).origin, selector }),
});

export const PROVIDER_EVIDENCE = Object.freeze({
  google: Object.freeze([destination(`${accountOrigin('google')}/personal-info`, null,
    'a[href*="SignOutOptions"][aria-label*="Google Account"], a[href*="/Logout"]')]),
  // PROVIDERKEEP1112 Part C (Verifier fault #3): GitHub verifies handle logins on /settings/profile (exact user-login)
  // and email logins on /settings/emails (exact signed-in email address), never matching an arbitrary logged-in account.
  github: Object.freeze([
    destination(`${accountOrigin('github')}/settings/profile`, 'handle',
      'form[action="/users"] input[name="user[name]"]'),
    destination(`${accountOrigin('github')}/settings/emails`, 'email',
      'meta[name="user-login"][content]:not([content=""])'),
  ]),
  microsoft: Object.freeze([
    destination(accountOrigin('microsoft', 'myaccount'), 'work_school', '#mectrl_main_trigger'),
    destination(`${accountOrigin('microsoft', 'account')}/profile`, 'personal',
      'a[href*="logout"], a[href*="signout"], button[data-bi-id="signout"]'),
  ]),
  apple: Object.freeze([destination(`${accountOrigin('apple', 'account')}/account/manage`, null,
    'button.sign-out, button[data-testid="sign-out"], a[href*="signout"]')]),
});

export function providerSignInUrl(provider) {
  return provider === 'microsoft' ? OAUTH_PROVIDER_DESCRIPTORS.microsoft.startUrl
    : provider === 'github' ? `${OAUTH_PROVIDER_DESCRIPTORS.github.origin}/login` : oauthOriginOf(provider);
}

export function exactAccountEvidence(provider, account, target) {
  if (typeof account !== 'string' || !account.trim() || !target?.expectedAuthenticated) return null;
  const value = JSON.stringify(account.trim()).replace(/</gu, '\\3c ');
  const email = account.trim().includes('@');
  const delimited = JSON.stringify(`(${account.trim()})`).replace(/</gu, '\\3c ');
  const localPart = JSON.stringify(`(${account.trim()}@`).replace(/</gu, '\\3c ');
  const addressPattern = JSON.stringify(`^\\s*${account.trim().replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}\\s*$`);
  const githubMarker = () => {
    if (target.accountKind === 'email') {
      if (!email) return null;
      return `#settings-emails :text-matches(${addressPattern}, "i"), [data-test-selector="email-address"]:text-matches(${addressPattern}, "i"), .js-email-row:text-matches(${addressPattern}, "i")`;
    }
    return email ? null : `meta[name="user-login"][content=${value} i]`;
  };
  const selectors = {
    google: email ? `a[href*="SignOutOptions"][aria-label$=${delimited} i]`
      : `a[href*="SignOutOptions"][aria-label*=${localPart} i]`,
    github: githubMarker(),
    microsoft: `#mectrl_currentAccount_secondary:text-matches(${addressPattern}, "i")`,
  };
  const marker = target.accountSelector?.(account.trim()) ?? selectors[provider];
  // Apple has no exact-account marker in the supported layout. Preserve its
  // destination, but do not award a badge from a sign-out control alone.
  if (!marker) return null;
  return { ...target.expectedAuthenticated,
    selector: `:root:has(${target.expectedAuthenticated.selector}):has(${marker})` };
}

export function providerEvidenceDestinations(provider, { account } = {}) {
  return (PROVIDER_EVIDENCE[provider] ?? []).map(target => ({ ...target,
    expectedAuthenticated: exactAccountEvidence(provider, account, target) }));
}
