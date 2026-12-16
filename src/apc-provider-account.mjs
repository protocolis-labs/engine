import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { identityIdForAccount, providerForOrigin } from './apc-broker-identities.mjs';

// Provider-owned positive account evidence, never inferred from body text,
// an arbitrary caller selector, a URL alone, or the presence of cookies.
export const validGitHubAccount = value => typeof value === 'string'
  && /^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/iu.test(value) && !value.includes('--');

export async function readProviderAccount(page) {
  if (!page || page.isClosed?.()) return null;
  let url;
  try { url = new URL(page.url()); } catch { return null; }
  if (url.origin !== 'https://github.com' || /^\/(?:login|logout|sessions|signup|join)(?:\/|$)/u.test(url.pathname)) return null;
  let timer;
  try {
    const account = await Promise.race([
      page.evaluate(() => {
        if (location.origin !== 'https://github.com') return null;
        const markers = document.querySelectorAll('meta[name="user-login"]');
        return markers.length === 1 ? markers[0].getAttribute('content') : null;
      }),
      new Promise(resolve => { timer = setTimeout(() => resolve(null), 2000); }),
    ]);
    return page.url() === url.href && validGitHubAccount(account)
      ? { provider: 'github', origin: url.origin, account } : null;
  } catch { return null; }
  finally { clearTimeout(timer); }
}

// Shared across bridge/TUI instances using the same open vault. A discovered
// entry cannot acquire browser custody until its metadata is durable.
const pendingDiscoveries = new WeakMap();
export function markDiscoveryPending(vault, entry) {
  if (!pendingDiscoveries.has(vault)) pendingDiscoveries.set(vault, new Set());
  pendingDiscoveries.get(vault).add(entry.id);
}
export async function ensureDiscoverySaved(vault, entry) {
  const pending = pendingDiscoveries.get(vault);
  if (!pending?.has(entry.id)) return;
  await vault.save();
  pending.delete(entry.id);
}

// CONNECT27 marks scopes-only API scaffolds before any client credential exists.
export const profileKind = (vault, entry) => (entry.fields.some(field => field.label === 'profile kind')
  && releaseBrokerValue(vault, entry.id, 'profile kind') === 'api-client') || ['client id', 'client secret', 'refresh token']
  .some(label => entry.fields.some(field => field.label === label)
    && !vault.fieldIsEmpty(entry.id, label)) ? 'api' : 'browser';

// Only these two public metadata fields define a linked provider account.
// Credential fields and values never enter this registration description.
export function linkedProfileMetadata(vault, entry) {
  const get = label => entry.fields.some(field => field.label === label)
    ? releaseBrokerValue(vault, entry.id, label) : null;
  const profileIdentityId = get('profile identity');
  if (!profileIdentityId) return {};
  const source = vault.entriesByType('oauth-profile').find(row => row.id === get('profile account'));
  const provider = source && providerForOrigin(source.origin);
  if (!provider || source.fields.some(row => row.label === 'profile identity')
    || identityIdForAccount(provider, source.id) !== profileIdentityId) {
    throw Object.assign(new Error('The source account for this linked profile is unavailable.'), { code: 'identity_profile_link_invalid' });
  }
  return { profileIdentityId, accountName: get('account') };
}
