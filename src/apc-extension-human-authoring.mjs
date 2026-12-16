import { withVaultCustodyRead } from './apc-broker-read-guard.mjs';
import { createHash, randomInt } from 'node:crypto';
import kdbx from 'kdbxweb';
import { siteLockDecision } from './apc-broker-site-lock.mjs';
import { humanOrigin, humanFillRevision, humanLoginAssociated, humanLoginMatchType, humanLoginEligible, isHumanLogin, nativeEntryLockDescriptor } from './apc-extension-human-matching.mjs';

// Browser authoring deliberately lives beside (rather than inside) the read-only
// autofill matcher.  Its result is private data and must only be handed to a
// caller through the engine private-frame sink.
const IDENTITY = "local.keeweb.keevault.identity.v1";
const PREFERENCES = "local.keeweb.keevault.browser-preferences.v1";
const REQUEST = "local.keeweb.keevault.authoring-request-id.v1";
const JOURNAL = "local.keeweb.keevault.authoring-journal.v1";
const LIMIT = 512;
const identityKeys = new Set([
    "given-name",
    "additional-name",
    "family-name",
    "name",
    "email",
    "tel",
    "organization",
    "address-line1",
    "address-line2",
    "address-level2",
    "address-level1",
    "postal-code",
    "country",
]);
function str(v, max = LIMIT, empty = true) {
    if (typeof v !== "string" ||
        v.length > max ||
        /[\0-\x1f\x7f]/.test(v) ||
        (!empty && !v))
        throw Error("invalid_argument");
    return v;
}
function note(v) {
    if (typeof v !== "string" || v.length > 4096 || /\0|\x7f/.test(v))
        throw Error("invalid_argument");
    return v;
}
function entryRef(e) {
    return `keevault://${Buffer.from(e.uuid.bytes).toString("base64url")}`;
}
function groupRef(g) {
    return `keevault-group://${Buffer.from(g.uuid.bytes).toString("base64url")}`;
}
function revision(hash, e) {
    return `keevault-authoring-revision://${createHash("sha256").update("authoring-v1\0").update(hash).update(e.uuid.bytes).digest("base64url")}`;
}
function value(e, key) {
    const v = e.fields.get(key);
    if (typeof v === "string")
        return v;
    if (v instanceof kdbx.ProtectedValue) {
        const b = v.getBinary();
        try {
            return new TextDecoder().decode(b);
        }
        finally {
            b.fill(0);
        }
    }
    return "";
}
function label(e, key) {
    const v = e.fields.get(key);
    if (typeof v === "string")
        return v.slice(0, 512);
    // APC's default protection of titles and user names is not the person's choice: show them in their own UI.
    if (v && (key === "Title" || key === "UserName") && e.fields.has("APC Type"))
        return v.getText().slice(0, 512);
    return v ? "[protected]" : "";
}
function protectedValue(text) {
    const b = Buffer.from(text);
    try {
        return kdbx.ProtectedValue.fromBinary(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
    }
    finally {
        b.fill(0);
    }
}
function marker(e, key) {
    return e.customData?.get(key)?.value === "1";
}
function mark(e, key, v) {
    e.customData ??= new Map();
    e.customData.set(key, { value: v, lastModified: new Date() });
}
function pathOf(g) {
    const p = [];
    for (let x = g; x; x = x.parentGroup)
        p.push(x.name);
    return p.reverse().join("/");
}
const isLogin = isHumanLogin;
function password(length, symbols) {
    const sets = [
        "abcdefghijkmnopqrstuvwxyz",
        "ABCDEFGHJKLMNPQRSTUVWXYZ",
        "23456789",
        ...(symbols ? ["!@#$%^&*()-_=+[]{}:,.?"] : []),
    ];
    const all = sets.join("");
    const out = sets.map((s) => s[randomInt(s.length)]);
    while (out.length < length)
        out.push(all[randomInt(all.length)]);
    for (let i = out.length - 1; i; i--) {
        const j = randomInt(i + 1);
        [out[i], out[j]] = [out[j], out[i]];
    }
    return out.join("");
}
function prefs(e, descriptorOf = nativeEntryLockDescriptor) {
    const d = {
        defaultIdentityRef: "",
        defaultGroupRef: "",
        passwordLength: 24,
        symbols: true,
        suggestSignup: true,
        offerIdentities: true,
    };
    if (!e)
        return d;
    siteLockDecision(descriptorOf(e), undefined);
    try {
        const p = JSON.parse(value(e, "Notes"));
        if (!p || typeof p !== 'object' || Array.isArray(p) ||
            Object.keys(p).some(k => !Object.hasOwn(d, k)) ||
            !Number.isInteger(p.passwordLength) || p.passwordLength < 8 || p.passwordLength > 128 ||
            ['symbols', 'suggestSignup', 'offerIdentities'].some(k => typeof p[k] !== 'boolean') ||
            typeof p.defaultGroupRef !== 'string' || typeof p.defaultIdentityRef !== 'string')
            return d;
        return { ...d, ...p };
    }
    catch {
        return d;
    }
}
function validatePrefs(v, db) {
    const keys = [
        "defaultIdentityRef",
        "defaultGroupRef",
        "passwordLength",
        "symbols",
        "suggestSignup",
        "offerIdentities",
    ];
    if (!v ||
        typeof v !== "object" ||
        Array.isArray(v) ||
        Object.keys(v).some((k) => !keys.includes(k)) ||
        Object.keys(v).length !== keys.length)
        throw Error("invalid_argument");
    const p = v;
    if (typeof p.defaultIdentityRef !== "string" ||
        typeof p.defaultGroupRef !== "string" ||
        !Number.isInteger(p.passwordLength) ||
        p.passwordLength < 8 ||
        p.passwordLength > 128 ||
        typeof p.symbols !== "boolean" ||
        typeof p.suggestSignup !== "boolean" ||
        typeof p.offerIdentities !== "boolean")
        throw Error("invalid_argument");
    if (p.defaultIdentityRef &&
        (!find(db, p.defaultIdentityRef) ||
            !marker(find(db, p.defaultIdentityRef), IDENTITY)))
        throw Error("not_found");
    if (p.defaultGroupRef)
        findGroup(db, p.defaultGroupRef);
    return p;
}
function find(db, ref) {
    const e = Array.from(db.getDefaultGroup().allEntries()).find((x) => entryRef(x) === ref);
    if (!e || !humanLoginEligible(e, db))
        throw Error("not_found");
    return e;
}
function groups(db) {
    return Array.from(db.getDefaultGroup().allGroups()).filter((g) => {
        for (let p = g; p; p = p.parentGroup) {
            if (p.uuid.id === db.meta.recycleBinUuid?.id ||
                p.enableSearching === false)
                return false;
        }
        return true;
    });
}
function findGroup(db, ref) {
    if (!ref)
        return defaultGroup(db);
    const g = groups(db).find((x) => groupRef(x) === ref);
    if (!g)
        throw Error("not_found");
    return g;
}
function defaultGroup(db) {
    const root = db.getDefaultGroup();
    if (!groups(db).includes(root))
        throw Error('not_found');
    return (groups(db).find((g) => g.name === "Browser Logins" && g.parentGroup === root) ?? db.createGroup(root, "Browser Logins"));
}
function canonical(value) {
    if (Array.isArray(value))
        return `[${value.map(canonical).join(",")}]`;
    if (value && typeof value === "object")
        return `{${Object.keys(value)
            .filter((k) => value[k] !== undefined)
            .sort()
            .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
            .join(",")}}`;
    return JSON.stringify(value);
}
function fingerprint(r) {
    return createHash("sha256").update(canonical(r)).digest("base64url");
}
function digest(e) {
    return withVaultCustodyRead('native replay digest', () => createHash("sha256")
        .update(canonical({
        fields: [...e.fields.keys()]
            .sort()
            .map((k) => [
            k,
            value(e, k),
            e.fields.get(k) instanceof kdbx.ProtectedValue,
        ]),
        tags: e.tags,
        group: groupRef(e.parentGroup),
        expires: e.times.expires,
        expiryTime: e.times.expiryTime ? Math.floor(e.times.expiryTime.getTime() / 1000) : undefined,
        identity: marker(e, IDENTITY),
        preferences: marker(e, PREFERENCES),
    }))
        .digest("base64url"));
}
function journal(db) {
    try {
        const raw = db.meta.customData?.get(JOURNAL)?.value;
        const parsed = raw ? JSON.parse(raw) : [];
        if (!Array.isArray(parsed) ||
            parsed.length > 200 ||
            parsed.some((r) => !r ||
                [
                    "requestId",
                    "operation",
                    "origin",
                    "ref",
                    "fingerprint",
                    "entryDigest",
                ].some((k) => typeof r[k] !== "string")))
            throw Error();
        return parsed;
    }
    catch {
        throw Error("authoring_failed");
    }
}
function recordJournal(db, r, e) {
    const rows = journal(db).filter((x) => x.requestId !== r.requestId);
    rows.push({
        requestId: r.requestId,
        operation: r.operation,
        origin: r.origin,
        ref: e ? entryRef(e) : "",
        fingerprint: fingerprint(r),
        entryDigest: e ? digest(e) : "",
    });
    db.meta.customData ??= new Map();
    db.meta.customData.set(JOURNAL, {
        value: JSON.stringify(rows.slice(-200)),
        lastModified: new Date(),
    });
}
function prior(db, r) {
    if (!r.requestId)
        return;
    const row = journal(db).find((x) => x.requestId === r.requestId);
    if (!row)
        return;
    if (row.fingerprint !== fingerprint(r) ||
        row.operation !== r.operation ||
        row.origin !== r.origin)
        throw Error("idempotency_conflict");
    if (row.ref) {
        let e;
        try {
            e = find(db, row.ref);
        }
        catch {
            throw Error("replay_stale");
        }
        if (row.entryDigest !== digest(e))
            throw Error("replay_stale");
        return e;
    }
    return undefined;
}
function cleanError(e) {
    if (e?.code === 'broker_site_locked') return e.code;
    return e instanceof Error &&
        [
            "invalid_argument",
            "not_found",
            "revision_conflict",
            "existing_entry_conflict",
            "idempotency_conflict",
            "replay_stale",
            "broker_site_locked",
        ].includes(e.message)
        ? e.message
        : "authoring_failed";
}
export function validateAuthoringRequest(r) {
    if (!r || typeof r !== "object" || Array.isArray(r))
        throw Error("invalid_argument");
    const x = r;
    humanOrigin(x.origin);
    const allowed = {
        context: ["operation", "origin"],
        "login-read": ["operation", "origin", "ref", "revision"],
        "identity-read": ["operation", "origin", "ref"],
        "save-login": [
            "operation",
            "origin",
            "requestId",
            "title",
            "username",
            "password",
            "generate",
            "length",
            "symbols",
            "groupRef",
            "notes",
            "tags",
            "ref",
            "revision",
        ],
        "save-identity": [
            "operation",
            "origin",
            "requestId",
            "ref",
            "revision",
            "title",
            "fields",
        ],
        "save-preferences": ["operation", "origin", "requestId", "preferences"],
    };
    if (!Object.hasOwn(allowed, x.operation) ||
        Object.keys(x).some((k) => !allowed[x.operation].includes(k)))
        throw Error("invalid_argument");
    if (x.requestId !== undefined && !/^[A-Za-z0-9_-]{8,96}$/.test(x.requestId))
        throw Error("invalid_argument");
}
export function authoringAction(db, sourceHash, r, personType, personCreate, personSet, descriptorOf = nativeEntryLockDescriptor) {
    try {
        validateAuthoringRequest(r);
        const root = db.getDefaultGroup(), all = Array.from(root.allEntries()), pref = all.find((e) => marker(e, PREFERENCES) && humanLoginEligible(e, db));
        const replay = r.requestId ? prior(db, r) : undefined;
        if (replay) siteLockDecision(descriptorOf(replay), undefined);
        if (r.operation === "context")
            return {
                changed: false,
                result: {
                    ok: true,
                    vaultName: db.meta.name || "",
                    groups: groups(db)
                        .slice(0, 200)
                        .map((g) => ({
                        ref: groupRef(g),
                        name: g.name.slice(0, 256),
                        path: pathOf(g).slice(0, 1024),
                    })),
                    matches: all
                        .filter(isLogin)
                        .filter((e) => humanLoginEligible(e, db) &&
                        humanLoginMatchType(e, r.origin) &&
                        (e.fields.get("Password") || e.fields.get("UserName")))
                        .sort((a, b) => Number(humanLoginMatchType(a, r.origin) === 'title') - Number(humanLoginMatchType(b, r.origin) === 'title'))
                        .slice(0, 30)
                        .map((e) => {
                        siteLockDecision(descriptorOf(e), undefined);
                        return {
                        ref: entryRef(e),
                        title: label(e, "Title"),
                        username: label(e, "UserName"),
                        revision: revision(sourceHash, e),
                        fillRevision: humanFillRevision(sourceHash, e),
                        matchType: humanLoginMatchType(e, r.origin),
                    }; }),
                    identities: all
                        .filter((e) => marker(e, IDENTITY) && humanLoginEligible(e, db))
                        .slice(0, 50)
                        .map((e) => {
                        siteLockDecision(descriptorOf(e), undefined);
                        return {
                        ref: entryRef(e),
                        title: label(e, "Title"),
                        revision: revision(sourceHash, e),
                    }; }),
                    preferences: prefs(pref, descriptorOf),
                },
            };
        if (r.operation === "login-read") {
            const e = find(db, str(r.ref, 128, false));
            siteLockDecision(descriptorOf(e), undefined);
            if (!isLogin(e) ||
                !humanLoginEligible(e, db) ||
                !humanLoginAssociated(e, r.origin) ||
                !r.revision ||
                revision(sourceHash, e) !== r.revision)
                throw Error("revision_conflict");
            return {
                changed: false,
                result: {
                    ok: true,
                    login: {
                        ref: entryRef(e),
                        title: value(e, "Title"),
                        username: value(e, "UserName"),
                        notes: value(e, "Notes"),
                        tags: [...e.tags],
                        groupRef: groupRef(e.parentGroup),
                        groupPath: pathOf(e.parentGroup),
                        revision: revision(sourceHash, e),
                    },
                },
            };
        }
        if (r.operation === "identity-read") {
            const e = find(db, str(r.ref, 128, false));
            siteLockDecision(descriptorOf(e), undefined);
            if (!marker(e, IDENTITY))
                throw Error("not_found");
            const fields = {};
            for (const k of identityKeys)
                fields[k] = value(e, k);
            return {
                changed: false,
                result: {
                    ok: true,
                    identity: {
                        ref: entryRef(e),
                        title: value(e, "Title"),
                        revision: revision(sourceHash, e),
                        fields,
                    },
                },
            };
        }
        if (replay && r.operation === "save-login")
            return {
                changed: false,
                result: {
                    ok: true,
                    saved: {
                        ref: entryRef(replay),
                        title: value(replay, "Title"),
                        username: value(replay, "UserName"),
                        revision: revision(sourceHash, replay),
                        groupRef: groupRef(replay.parentGroup),
                        groupPath: pathOf(replay.parentGroup),
                    },
                    credential: {
                        username: value(replay, "UserName"),
                        password: value(replay, "Password"),
                    },
                    committed: true,
                },
            };
        if (replay && r.operation === "save-identity") {
            const fields = {};
            for (const k of identityKeys)
                fields[k] = value(replay, k);
            return {
                changed: false,
                result: {
                    ok: true,
                    identity: {
                        ref: entryRef(replay),
                        title: value(replay, "Title"),
                        revision: revision(sourceHash, replay),
                        fields,
                    },
                    committed: true,
                },
            };
        }
        if (r.operation === "save-preferences" &&
            r.requestId &&
            journal(db).some((x) => x.requestId === r.requestId))
            return {
                changed: false,
                result: { ok: true, preferences: prefs(pref, descriptorOf), committed: true },
            };
        if (r.operation === "save-preferences") {
            if (!r.requestId)
                throw Error("invalid_argument");
            const p = validatePrefs(r.preferences, db);
            let e = pref;
            if (!e) {
                e = personCreate(root, "address");
                if (!personSet(e, "Title", "KeeVault Browser Preferences", false)) e.fields.set("Title", "KeeVault Browser Preferences");
                mark(e, PREFERENCES, "1");
            }
            if (!personSet(e, "Notes", JSON.stringify(p), true)) e.fields.set("Notes", JSON.stringify(p));
            e.times.update();
            personType?.(e, "address", {agent:false});
            recordJournal(db, r, e);
            return {
                changed: true,
                result: { ok: true, preferences: p, committed: true },
            };
        }
        if (r.operation === "save-identity") {
            if (!r.requestId ||
                !r.title ||
                !r.fields ||
                typeof r.fields !== "object" ||
                Array.isArray(r.fields))
                throw Error("invalid_argument");
            const fields = {};
            for (const [k, v] of Object.entries(r.fields)) {
                if (!identityKeys.has(k))
                    throw Error("invalid_argument");
                fields[k] = str(v, 512);
            }
            let e = r.ref ? find(db, str(r.ref, 128, false)) : undefined;
            if (e) {
                siteLockDecision(descriptorOf(e), undefined);
                if (!marker(e, IDENTITY) ||
                    !r.revision ||
                    revision(sourceHash, e) !== r.revision)
                    throw Error("revision_conflict");
                e.pushHistory();
            }
            else
                e = personCreate(root, "address");
            if (!personSet(e, "Title", str(r.title, 256, false), false)) e.fields.set("Title", str(r.title, 256, false));
            for (const k of identityKeys) {
                if (fields[k] !== undefined) {
                    if (!personSet(e, k, fields[k], true)) e.fields.set(k, protectedValue(fields[k]));
                }
                else
                    e.fields.delete(k);
            }
            mark(e, IDENTITY, "1");
            e.times.update();
            personType?.(e, "address", {agent:false});
            recordJournal(db, r, e);
            return {
                changed: true,
                result: {
                    ok: true,
                    identity: {
                        ref: entryRef(e),
                        title: value(e, "Title"),
                        revision: "",
                        fields,
                    },
                    committed: true,
                },
            };
        }
        if (r.operation === "save-login") {
            if (!r.requestId ||
                (r.password !== undefined && r.generate !== undefined) ||
                (r.generate !== undefined && typeof r.generate !== "boolean") ||
                (r.symbols !== undefined && typeof r.symbols !== "boolean") ||
                (r.length !== undefined &&
                    (!Number.isInteger(r.length) || r.length < 8 || r.length > 128)) ||
                ((r.length !== undefined || r.symbols !== undefined) &&
                    r.generate !== true))
                throw Error("invalid_argument");
            const username = str(r.username ?? "", 512);
            let e = r.ref ? find(db, str(r.ref, 128, false)) : undefined;
            if (e) {
                siteLockDecision(descriptorOf(e), undefined);
                if (!isLogin(e) ||
                    !humanLoginEligible(e, db) ||
                    !humanLoginAssociated(e, r.origin) ||
                    !r.revision ||
                    revision(sourceHash, e) !== r.revision)
                    throw Error("revision_conflict");
                e.pushHistory();
            }
            else {
                if (r.password === undefined && r.generate !== true)
                    throw Error("invalid_argument");
                const dup = all.find((x) => isLogin(x) &&
                    humanLoginEligible(x, db) &&
                    humanLoginAssociated(x, r.origin) &&
                    value(x, "UserName") === username);
                if (dup)
                    throw Error("existing_entry_conflict");
                e = personCreate(r.groupRef || prefs(pref, descriptorOf).defaultGroupRef
                    ? findGroup(db, r.groupRef || prefs(pref, descriptorOf).defaultGroupRef)
                    : defaultGroup(db), "login", r.origin);
            }
            const pass = r.password !== undefined
                ? str(r.password, 1024, false)
                : r.generate
                    ? password(Number.isInteger(r.length) && r.length >= 8 && r.length <= 128
                        ? r.length
                        : prefs(pref, descriptorOf).passwordLength, r.symbols ?? prefs(pref, descriptorOf).symbols)
                    : undefined;
            if (r.title !== undefined && !personSet(e, "Title", str(r.title, 256), false))
                e.fields.set("Title", str(r.title, 256));
            if (r.username !== undefined && !personSet(e, "UserName", username, e.fields.get("UserName") instanceof kdbx.ProtectedValue))
                e.fields.set("UserName", e.fields.get("UserName") instanceof kdbx.ProtectedValue ? protectedValue(username) : username);
            if (pass !== undefined && !personSet(e, "Password", pass, true))
                e.fields.set("Password", protectedValue(pass));
            if (r.notes !== undefined && !personSet(e, "Notes", note(r.notes), true))
                e.fields.set("Notes", note(r.notes));
            if (r.tags !== undefined) {
                if (!Array.isArray(r.tags) || r.tags.length > 32)
                    throw Error("invalid_argument");
                e.tags = Array.from(new Set(r.tags.map((x) => str(x, 96, false))));
            }
            if (r.ref && r.groupRef !== undefined &&
                e.parentGroup !== findGroup(db, r.groupRef || prefs(pref, descriptorOf).defaultGroupRef)) {
                db.move(e, findGroup(db, r.groupRef || prefs(pref, descriptorOf).defaultGroupRef));
            }
            e.times.update();
            personType?.(e, "login", {agent:false});
            recordJournal(db, r, e);
            return {
                changed: true,
                result: {
                    ok: true,
                    saved: {
                        ref: entryRef(e),
                        title: value(e, "Title"),
                        username: value(e, "UserName"),
                        revision: "",
                        groupRef: groupRef(e.parentGroup),
                        groupPath: pathOf(e.parentGroup),
                    },
                    credential: {
                        username: value(e, "UserName"),
                        password: value(e, "Password"),
                    },
                    committed: true,
                },
            };
        }
        throw Error("invalid_argument");
    }
    catch (e) {
        const code = cleanError(e);
        throw Object.assign(Error(code), code === 'broker_site_locked' ? { code } : {});
    }
}
