import { DOCUMENT_KIND_FIELD, isDocumentType } from './pure/profile-schema.mjs';
import { withNativeDiscoveryRead } from './apc-broker-read-guard.mjs';
import { createHash } from "node:crypto";
import kdbx from "kdbxweb";
import { parse } from "tldts";
import { siteLockDecision } from './apc-broker-site-lock.mjs';
// A discovery hint only, never an origin association or automatic-fill grant.
// The caller still binds a human selection to the exact origin/ref/revision.
const GENERIC = new Set(['www', 'com', 'net', 'org', 'mail', 'email', 'login', 'signin', 'account', 'accounts',
    'password', 'passwords', 'admin', 'auth', 'sso', 'personal', 'work', 'test', 'localhost', 'api']);
const QUALIFIERS = new Set(['my', 'personal', 'work', 'account', 'accounts', 'login', 'password', 'id']);
export function titleMatchesDomain(title, origin) {
    if (typeof title !== 'string' || !title.trim() || title.length > 512 || /[\u0000-\u001f\u007f]/.test(title))
        return false;
    let u;
    try {
        u = new URL(origin);
    }
    catch {
        return false;
    }
    if (u.origin !== origin || u.protocol !== 'https:' || u.username || u.password || u.port ||
        u.hostname.includes('xn--') || !/^[a-z0-9.-]+$/.test(u.hostname))
        return false;
    const domain = parse(u.hostname, { allowPrivateDomains: true });
    if (!domain.isIcann || domain.isPrivate || domain.isIp || !domain.domain || !domain.domainWithoutSuffix)
        return false;
    // A domain written in the title is stronger than a brand word: its suffix
    // An explicit domain must match the registrable domain.
    const explicit = title.toLowerCase().match(/\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+\b/g);
    if (explicit?.length) {
        if (explicit.length !== 1)
            return false;
        const named = parse(explicit[0], { allowPrivateDomains: true });
        return named.isIcann === true && !named.isPrivate && named.domain === domain.domain;
    }
    const words = title.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const brand = domain.domainWithoutSuffix;
    if (brand.length < 3 || GENERIC.has(brand))
        return false;
    const meaningful = words.filter(word => !QUALIFIERS.has(word));
    return meaningful.includes(brand) || meaningful.join('') === brand;
}
export const HUMAN_ERRORS = ['invalid_argument', 'site_not_associated', 'revision_conflict',
    'credential_unavailable', 'private_delivery_required', 'broker_site_locked'];
export function humanOrigin(value) {
    if (typeof value !== 'string' || value.length > 512)
        throw Error('invalid_argument');
    let u;
    try { u = new URL(value); } catch { throw Error('invalid_argument'); }
    if (u.origin !== value || u.username || u.password ||
        (u.protocol !== 'https:' && !(u.protocol === 'http:' &&
            ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))))
        throw Error('invalid_argument');
    return u.origin;
}
export function validateHumanRequest(r) {
    humanOrigin(r.origin);
    if (r.action === 'human-login-matches') {
        if (r.ref !== undefined || r.expectedRevision !== undefined || r.mode !== undefined || r.allowTitleMatch !== undefined ||
            (r.query !== undefined && (typeof r.query !== 'string' || r.query.length > 256)))
            throw Error('invalid_argument');
    }
    else if (r.action === 'human-login-fill') {
        if (r.query !== undefined || (r.allowTitleMatch !== undefined && typeof r.allowTitleMatch !== 'boolean') || typeof r.ref !== 'string' || !/^keevault:\/\/[A-Za-z0-9_-]{22}$/.test(r.ref) ||
            typeof r.expectedRevision !== 'string' || !/^keevault-human-revision:\/\/[A-Za-z0-9_-]{43}$/.test(r.expectedRevision) ||
            !['login', 'username'].includes(r.mode ?? ''))
            throw Error('invalid_argument');
    }
    else
        throw Error('invalid_argument');
}
function text(entry, label) {
    const value = entry.fields.get(label);
    if (typeof value === 'string')
        return value;
    if (!(value instanceof kdbx.ProtectedValue))
        return '';
    const bytes = withNativeDiscoveryRead(label, () => value.getBinary());
    try {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }
    finally {
        bytes.fill(0);
    }
}
// Personal entries and browser settings never enter the login matcher.
const privateDocument = entry => entry.fields.has(DOCUMENT_KIND_FIELD) || isDocumentType(text(entry, 'APC Type'));
export function isHumanLogin(e) {
    if (privateDocument(e)) return false;
    return !['local.keeweb.keevault.identity.v1', 'local.keeweb.keevault.browser-preferences.v1']
        .some(key => e.customData?.get(key)?.value === '1')
        // PROFILES35: a person's profile, their email and phone items and a crypto wallet are personal entries too.
        && !['address', 'bank-account', 'card', 'profile', 'email', 'phone', 'crypto-wallet'].includes(text(e, 'APC Type'));
}
function fillLabel(entry, name) {
    const value = entry.fields.get(name);
    if (typeof value === 'string')
        return value.slice(0, 512);
    // APC protects every title and user name it writes as a default, not a choice: the person's own picker shows
    // them. A field protected in a KeePass app could itself be a token, so it keeps the placeholder.
    if (value && (name === 'Title' || name === 'UserName') && entry.fields.has('APC Type'))
        return value.getText().slice(0, 512);
    return value ? '[protected]' : '';
}
function ref(entry) {
    return 'keevault://' + Buffer.from(entry.uuid.bytes).toString('base64url');
}
export function humanFillRevision(sourceHash, entry) {
    return 'keevault-human-revision://' + createHash('sha256').update('human-autofill-v1\0')
        .update(sourceHash).update(entry.uuid.bytes).digest('base64url');
}
export function humanLoginEligible(entry, db) {
    if (privateDocument(entry)) return false;
    for (let group = entry.parentGroup; group; group = group.parentGroup) {
        if (group.uuid.id === db.meta.recycleBinUuid?.id || group.enableSearching === false)
            return false;
    }
    if (entry.times.expires && (!entry.times.expiryTime || entry.times.expiryTime.getTime() <= Date.now()))
        return false;
    return text(entry, 'KP2A_HideFromAutoFill').toLowerCase() !== 'true';
}
export function humanLoginAssociated(entry, origin) {
    for (const key of entry.fields.keys()) {
        if (key !== 'URL' && !/^KP2A_URL(?:_\d+)?$/.test(key))
            continue;
        let value = text(entry, key).trim();
        if (!value || value.length > 4096)
            continue;
        if (!value.includes('://'))
            value = 'https://' + value;
        try {
            const u = new URL(value);
            if (!u.username && !u.password && humanOrigin(u.origin) === origin)
                return true;
        }
        catch { /* An invalid saved URL is not an association. */ }
    }
    return false;
}
export function humanLoginMatchType(entry, origin) {
    if (humanLoginAssociated(entry, origin))
        return 'url';
    // Saved associations take precedence, even when malformed or pointing at a
    // different site. Title heuristics must never override an explicit website.
    for (const key of entry.fields.keys()) {
        // Unknown/legacy URL label variants still block a heuristic; only the
        // canonical supported labels above can grant an exact association.
        if (/^(?:URL|KP2A_URL.*)$/i.test(key) && text(entry, key).trim())
            return;
    }
    if (titleMatchesDomain(entry.fields.get('Title'), origin))
        return 'title';
}
// Standalone callers have no person-decision sidecar. A raw mirror can only
// restrict this compatibility path; the vault always supplies its authority.
export function nativeEntryLockDescriptor(entry) {
    return { origin: text(entry, 'URL'), siteLocked: entry.fields.has('APC Site Lock') };
}
export function humanVaultAction(db, sourceHash, r, transfer, descriptorOf = nativeEntryLockDescriptor) {
    validateHumanRequest(r);
    const entries = Array.from(db.getDefaultGroup().allEntries()).filter(e => humanLoginEligible(e, db) && isHumanLogin(e));
    if (r.action === 'human-login-matches') {
        const query = (r.query ?? '').trim().toLowerCase();
        const matches = entries.filter(e => e.fields.get('Password') || e.fields.get('UserName'))
            .map(entry => ({ entry, matchType: humanLoginMatchType(entry, r.origin) }))
            .filter(row => row.matchType)
            .sort((a, b) => Number(a.matchType === 'title') - Number(b.matchType === 'title'))
            .filter(({ entry: e }) => {
            // Native capture does not prove top/frame/form destinations. A
            // locked entry is left out of the list, per entry; every other
            // entry is listed exactly as main lists it.
            try { siteLockDecision(descriptorOf(e), undefined); return true; }
            catch (error) { if (error?.code === 'broker_site_locked') return false; throw error; }
            })
            .map(({ entry: e, matchType }) => ({ ref: ref(e), title: fillLabel(e, 'Title') || 'Untitled account',
            username: fillLabel(e, 'UserName'), revision: humanFillRevision(sourceHash, e), matchType }))
            .filter(e => !query || `${e.title}\n${e.username}`.toLowerCase().includes(query));
        return { ok: true, action: r.action, matches: matches.slice(0, 30), truncated: matches.length > 30,
            credentialValueExposed: false, systemClipboardUsed: false };
    }
    if (!transfer)
        throw Error('private_delivery_required');
    const entry = entries.find(e => ref(e) === r.ref);
    if (entry) siteLockDecision(descriptorOf(entry), undefined);
    const matchType = entry && humanLoginMatchType(entry, r.origin);
    if (!entry || !matchType || (matchType === 'title' && r.allowTitleMatch !== true))
        throw Error('site_not_associated');
    if (humanFillRevision(sourceHash, entry) !== r.expectedRevision)
        throw Error('revision_conflict');
    let username = text(entry, 'UserName');
    let password = r.mode === 'login' ? text(entry, 'Password') : '';
    let bytes = Buffer.alloc(0);
    try {
        if ((r.mode === 'login' && !password) || (r.mode === 'username' && !username))
            throw Error('credential_unavailable');
        bytes = Buffer.from(JSON.stringify({ username, ...(r.mode === 'login' ? { password } : {}) }), 'utf8');
        if (bytes.length > 64 * 1024)
            throw Error('credential_unavailable');
        transfer(bytes);
        return { ok: true, action: r.action, ref: r.ref, credentialValueExposed: false, systemClipboardUsed: false };
    }
    finally {
        username = '';
        password = '';
        bytes.fill(0);
    }
}
