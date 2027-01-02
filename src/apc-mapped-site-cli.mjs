// Mapped sites: `apc site` — install a mapped site and run it without a browser. Every reply is one JSON line.
// The vault's values are released through the same gates as `apc credentials fill --target http` (the broker's release
// mode, a site lock, Site binding), for one request URL at a time, and the release is written to the credential audit.
import { getDomain } from 'tldts';
import { closeSync, lstatSync, openSync, readFileSync, readSync, writeSync, fsyncSync, appendFileSync } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

import { createSiteRuntime, SiteRuntimeError } from './apc-mapped-site-runtime.mjs';
import { SiteMapError } from './pure/mapped-site.mjs';
import { codeSourceFor, deriveTotpCode, totpEntriesFor, totpSeedFieldOf } from './apc-broker-totp.mjs';
import { autoMapStateDirectory } from './apc-auto-map-paths.mjs';

export const SITE_USAGE = `
apc site — mapped sites without a browser

  apc site add FILE.yaml|FILE.json [--login keevault://REF] [--bind NAME=VALUE]...   install or update a site map
  apc site bind SITE --login REF (--bind NAME=VALUE... | --bind-file FILE.json)   the facts enrolled with a login
  apc site allow SITE --login REF                              let a site use one more of the vault's logins
  apc site list | show SITE | remove SITE
  apc site drafts                                              the tasks APC saw done in the browser, kept for you
  apc site draft SITE [--login REF] [--draft OPERATION]       one task draft: its steps, its reasons, its map
  apc site add-draft SITE [--login REF] [--draft OPERATION] [--name OPERATION]
                                                                make a ready draft part of the site's map (by your word only)
  apc site signin SITE [--login REF] [--otp-stdin [--challenge REF]]
                                                                sign in without a browser, with the vault's values; the code on stdin
                                                                continues the ask it names (or the one ask standing), never another
  apc site run SITE OPERATION [--input JSON | --input-file FILE] [--login REF] [--no-signin] [--out FILE]
  apc site send SITE --url URL [--method GET] [--header 'Name: value']... [--data TEXT] [--login REF]
  apc site status SITE [--login REF] | signout SITE [--login REF]
  apc site clear SITE [--login REF]                           a person clears a latched stop (interactive terminal)
  apc site serve --socket PATH [--mode 600|660]                serve run/signin/status/list/show on a local unix socket

Environment: APC_MAPPED_SITES_DIR (session store), APC_MAPPED_SITES_PROXY (http://host:port CONNECT egress proxy).

The map names every origin APC may contact and the origins that may receive the vault's values; nothing else is ever
contacted. Cookies and captured tokens stay in APC's encrypted session store and never appear in any reply. A read whose
answer is a PDF can be tested by its text (\`document\` in the map, with \`text: {contains: "{{input.reference}}"}\`): so a
receipt proves a booking. The text itself is never in a reply. Outcomes:
ok, signed_in, challenge, mfa, locked, reset, terms, credential_refused, rate_limited, unavailable, unexpected_page,
budget, login_required, refused, not_found, unknown (a write that may have reached the site; never replayed).
`;

class Usage extends Error { constructor(message) { super(message); this.code = 'usage'; } }
const usage = message => { throw new Usage(message); };

function parseArgs(argv, valued, flags = [], repeatable = []) {
  const options = {}; const positionals = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg.startsWith('--')) {
      const name = arg.slice(2);
      if (flags.includes(name)) { options[name] = true; continue; }
      if (!valued.includes(name) && !repeatable.includes(name)) usage(`unknown option ${arg}`);
      const value = argv[index + 1];
      if (value === undefined) usage(`${arg} takes a value`);
      index += 1;
      if (repeatable.includes(name)) (options[name] ??= []).push(value);
      else { if (options[name] !== undefined) usage(`${arg} is given twice`); options[name] = value; }
    } else positionals.push(arg);
  }
  return { options, positionals };
}

async function readMapFile(file) {
  if (!file) usage('name the map file');
  let text;
  try { text = readFileSync(path.resolve(file), 'utf8'); } catch { usage('the map file could not be read'); }
  if (/\.ya?ml$/iu.test(file)) {
    const yaml = (await import('js-yaml')).default;
    try { return yaml.load(text); } catch (error) { throw new SiteMapError(`not valid YAML (${error.reason ?? 'parse error'})`); }
  }
  try { return JSON.parse(text); } catch { throw new SiteMapError('not valid JSON (name a .yaml file for YAML)'); }
}

/** The vault as the runtime's credential source: opened once per command, only when a sign-in sends a value. */
// The windows whose code has already been made in this process, by entry and window (T5): a code is made once per window.
const otpWindowsUsed = new Set();
// One rule for both lanes: with fewer than these seconds left in a window, the next window's code is made instead.
const OTP_WINDOW_EDGE_SECONDS = 5;
const defaultSleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// A mapped site's sign-in is the broker's own work, with no window and no added approval, unless a
// person has set one. A new installation's untouched transfer setting (sobriety, tiered, human) therefore lets the broker
// sign in by itself, and only on the saved login's own site: the same registered domain over https, or the exact saved
// origin. Approval, PIN, and a reviewer or person chosen for every transfer stay in force.
export const untouchedTransferSetting = broker => broker?.transferMode === 'sobriety'
  && (broker.sobrietyPolicy ?? 'tiered') === 'tiered' && (broker.sobrietyEscalation ?? 'human') === 'human';
export function loginsOwnSite(savedOrigin, destination) {
  try {
    const saved = new URL(savedOrigin), target = new URL(destination);
    if (saved.origin === target.origin) return true;
    const domain = getDomain(saved.hostname, { allowPrivateDomains: true });
    return saved.protocol === 'https:' && target.protocol === 'https:' && domain !== null
      && domain === getDomain(target.hostname, { allowPrivateDomains: true });
  } catch { return false; }
}
const signInSettings = broker => untouchedTransferSetting(broker) ? { ...broker, transferMode: 'off' } : broker;

export function vaultCredentialSource({ openVault = null, brokerSettings = null, auditDir = null, environment = process.env, clock = Date.now, sleep = defaultSleep } = {}) {
  let vault = null;
  let settings;
  const deps = async () => {
    const cli = await import('./apc-credentials-cli.mjs');
    const http = await import('./apc-credentials-http.mjs');
    const { releaseBrokerValue } = await import('./apc-broker-value-release.mjs');
    return { cli, http, releaseBrokerValue };
  };
  const fail = (code, message = code) => { throw Object.assign(new Error(message), { code }); };
  async function entryFor(login, cli) {
    const id = cli.entryIdOfRef(login);
    if (!id) fail('ref_invalid');
    vault ??= await (openVault ?? cli.openBoundVault)();
    const entry = vault.list().entries.find(row => row.id === id);
    if (!entry) fail('entry_absent');
    return entry;
  }
  // The one entry whose code this login may use, under every gate the password goes through (off asks nobody; the entry is
  // bound to exactly this site). Throws the gate's own name; no code is made here.
  async function seedFor(login, url) {
    const { cli, http } = await deps();
    settings ??= await (brokerSettings ?? (async () => (await import('./apc-settings.mjs')).loadApcSettings().broker))();
    const gate = cli.releaseModeGate(signInSettings(settings));
    if (gate && !gate.allowed) fail(gate.error);
    const unsafe = http.unsafeEnvironment(environment);
    if (unsafe) fail('environment_unsafe');
    const owner = await entryFor(login, cli); // the login exists and the vault is open
    const destination = new URL(url);
    const source = codeSourceFor(vault, owner, destination.origin);
    if (!source.ok) fail(source.reason);
    const seed = source.entry;
    const terminal = cli.terminalReleaseGate(signInSettings(settings), seed, destination.origin);
    if (!terminal.allowed) fail(terminal.error);
    if (untouchedTransferSetting(settings) && !loginsOwnSite(seed.origin ?? '', destination)) fail('destination_not_saved_site');
    const allowed = http.httpDestinationGate(seed, destination, settings.siteBinding, 'one-time-code');
    if (!allowed.allowed) fail(allowed.error);
    if (!totpSeedFieldOf(seed)) fail('otp_unconfigured');
    return { seed, destination };
  }
  return {
    // The login's revision: its own change, or a change to the one-time-code entries bound to its site (T5: a person adding
    // the entry clears the latch that said it was missing).
    async describe(login) {
      const { cli } = await deps();
      const entry = await entryFor(login, cli);
      const seeds = totpEntriesFor(vault, entry.origin ?? null).map(seed => [seed.id, seed.modifiedAt, seed.fields.map(field => field.label)]);
      return { revision: createHash('sha256').update(JSON.stringify({ modifiedAt: entry.modifiedAt, fields: entry.fields.map(field => field.label), seeds })).digest('hex').slice(0, 16) };
    },
    async release(login, label, url) {
      const { cli, http, releaseBrokerValue } = await deps();
      settings ??= await (brokerSettings ?? (async () => (await import('./apc-settings.mjs')).loadApcSettings().broker))();
      const gate = cli.releaseModeGate(signInSettings(settings));
      if (gate && !gate.allowed) fail(gate.error);
      const unsafe = http.unsafeEnvironment(environment);
      if (unsafe) fail('environment_unsafe');
      const entry = await entryFor(login, cli);
      if (!entry.fields.some(field => field.label === label)) fail('field_absent');
      const destination = new URL(url);
      const terminal = cli.terminalReleaseGate(signInSettings(settings), entry, destination.origin);
      if (!terminal.allowed) fail(terminal.error);
      if (untouchedTransferSetting(settings) && !loginsOwnSite(entry.origin ?? '', destination)) fail('destination_not_saved_site');
      const allowed = http.httpDestinationGate(entry, destination, settings.siteBinding, label);
      if (!allowed.allowed) fail(allowed.error);
      const value = releaseBrokerValue(vault, entry.id, label, { kind: 'endpoint', url: destination.href });
      if (auditDir) {
        try {
          appendFileSync(path.join(auditDir, 'credential-audit.jsonl'), `${JSON.stringify({ time: new Date().toISOString(), action: 'site-signin',
            ref: login, field: label, target: 'http', origin: destination.origin, outcome: 'released' })}\n`, { mode: 0o600 });
        } catch { /* as the credential CLI: the audit never carries or blocks a value */ }
      }
      return value;
    },
    // The login's own one-time code (T5), for exactly this URL: made from the seed entry bound to the same site, under the
    // gates the password goes through, once per window and never in the last seconds of one. The seed never leaves the
    // vault object; the code goes back to the runtime for one request and is dropped there.
    // Whether a code can be made for this login at this URL, without making one: the runtime asks before the first request.
    async peekOneTimeCode(login, url) {
      try { await seedFor(login, url); return { ok: true }; } catch (error) { return { ok: false, reason: typeof error?.code === 'string' ? error.code : 'vault_refused' }; }
    },
    async oneTimeCode(login, url) {
      const { seed, destination } = await seedFor(login, url);

      let made = deriveTotpCode(vault, seed, { now: clock() });
      if (!made.ok) fail(made.reason);
      const widthMs = made.period * 1000;
      // A window's code is made once in this process: the next code is the next window's, waited for.
      while (otpWindowsUsed.has(`${seed.id}:${made.periodStart}`)) {
        await sleep(Math.max(1, widthMs - (clock() % widthMs) + 50));
        made = deriveTotpCode(vault, seed, { now: clock() });
      }
      // Near a window's end the site may check the code in the next one: wait for it, then make that one's code.
      if (made.secondsLeft < OTP_WINDOW_EDGE_SECONDS) {
        await sleep(Math.max(1, made.secondsLeft * 1000 + 50));
        made = deriveTotpCode(vault, seed, { now: clock() });
        if (otpWindowsUsed.has(`${seed.id}:${made.periodStart}`)) { await sleep(Math.max(1, widthMs + 50)); made = deriveTotpCode(vault, seed, { now: clock() }); }
      }
      otpWindowsUsed.add(`${seed.id}:${made.periodStart}`);
      if (auditDir) {
        try {
          appendFileSync(path.join(auditDir, 'credential-audit.jsonl'), `${JSON.stringify({ time: new Date().toISOString(), action: 'site-signin',
            ref: login, field: 'one-time-code', target: 'http', origin: destination.origin, outcome: 'derived' })}\n`, { mode: 0o600 });
        } catch { /* the audit never carries or blocks a value */ }
      }
      return made.code;
    },
    close() { try { vault?.lock(); } catch { /* already locked */ } vault = null; },
  };
}

/**
 * An outbound HTTP CONNECT proxy for every mapped-site request (a production host whose egress is an allowlisted
 * proxy). HTTPS goes through the tunnel end to end; the proxy sees only the host it is asked to connect to.
 */
export async function proxiedFetch(proxyUrl) {
  let url;
  try { url = new URL(proxyUrl); } catch { throw new SiteRuntimeError('proxy_invalid', 'the proxy is an http://host:port URL'); }
  if (url.protocol !== 'http:' || url.pathname !== '/' || url.search || url.hash) throw new SiteRuntimeError('proxy_invalid', 'the proxy is an http://host:port URL');
  const { wireFetch } = await import('./apc-mapped-site-transport.mjs');
  return wireFetch({ proxy: url.href });
}

/**
 * The runtime a browser handover uses (the owner's siteAdopt op): APC's mapped-sites state and egress proxy, and no vault,
 * since adopting a signed-in browser session sends no vault value.
 */
export async function adoptSiteRuntime({ env = process.env } = {}) {
  const fetchImpl = env.APC_MAPPED_SITES_PROXY ? await proxiedFetch(env.APC_MAPPED_SITES_PROXY) : undefined;
  return createSiteRuntime({ stateDir: autoMapStateDirectory({ env }), environment: env, ...(fetchImpl ? { fetchImpl } : {}) });
}

/** The default runtime: APC's broker state root and the bound vault. For applications that import APC. */
export async function openSiteRuntime({ stateDir = null, credentials = null, env = process.env } = {}) {
  const { brokerStateRoot } = await import('./apc-broker-binding.mjs');
  const root = brokerStateRoot({ env });
  const source = credentials ?? vaultCredentialSource({ auditDir: root });
  const fetchImpl = env.APC_MAPPED_SITES_PROXY ? await proxiedFetch(env.APC_MAPPED_SITES_PROXY) : undefined;
  const runtime = createSiteRuntime({ stateDir: stateDir ?? autoMapStateDirectory({ env }), credentials: source, fetchImpl });
  return Object.assign(Object.create(null), runtime, { close: () => source.close?.() });
}

function readStdinLine() {
  const chunks = [];
  const buffer = Buffer.alloc(256);
  for (;;) {
    let read = 0;
    try { read = readSync(0, buffer, 0, buffer.length, null); } catch { break; }
    if (!read) break;
    chunks.push(Buffer.from(buffer.subarray(0, read)));
    if (buffer.subarray(0, read).includes(0x0a)) break;
  }
  return Buffer.concat(chunks).toString('utf8').split('\n')[0].trim();
}

function writeNewFile(file, bytes) {
  const fd = openSync(path.resolve(file), 'wx', 0o600);
  try { writeSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
}

export async function runSiteCli(argv, { out = text => process.stdout.write(text), runtimeFactory = openSiteRuntime,
  isPerson = () => Boolean(process.stdin.isTTY && process.stdout.isTTY), readOtp = readStdinLine } = {}) {
  const reply = value => { out(`${JSON.stringify(value)}\n`); return value.ok === false ? (value.error === 'usage' ? 2 : 1) : 0; };
  const action = argv[0];
  if (!action || ['help', '--help', '-h'].includes(action)) { out(SITE_USAGE); return 0; }
  let runtime = null;
  try {
    runtime = await runtimeFactory();
    const rest = argv.slice(1);
    // A binding file: a 0600 JSON object written by whoever holds the values, read here and never printed.
    const bindingFile = file => {
      if (file === undefined) return null;
      const resolved = path.resolve(file);
      let stat;
      try { stat = lstatSync(resolved); } catch { usage('the binding file could not be read'); }
      if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0) usage('the binding file is a regular file readable by its owner only (0600)');
      try { const value = JSON.parse(readFileSync(resolved, 'utf8')); if (value && typeof value === 'object' && !Array.isArray(value)) return value; } catch { /* below */ }
      return usage('the binding file holds one JSON object');
    };
    const bindingOf = list => {
      if (!list) return null;
      const binding = {};
      for (const item of list) {
        const at = item.indexOf('=');
        if (at < 1) usage('--bind takes NAME=VALUE');
        binding[item.slice(0, at)] = item.slice(at + 1);
      }
      return binding;
    };
    if (action === 'add') {
      const { options, positionals } = parseArgs(rest, ['login', 'bind-file'], [], ['bind']);
      if (positionals.length !== 1) usage('apc site add FILE');
      if (options.bind && options['bind-file'] !== undefined) usage('pass --bind or --bind-file, not both');
      return reply(runtime.install(await readMapFile(positionals[0]), { login: options.login ?? null, binding: bindingFile(options['bind-file']) ?? bindingOf(options.bind) }));
    }
    if (action === 'bind') {
      const { options, positionals } = parseArgs(rest, ['login', 'bind-file'], [], ['bind']);
      if (positionals.length !== 1 || (!options.bind) === (options['bind-file'] === undefined)) usage('apc site bind SITE --login REF (--bind NAME=VALUE... | --bind-file FILE)');
      return reply(runtime.bind(positionals[0], { login: options.login ?? null, binding: bindingFile(options['bind-file']) ?? bindingOf(options.bind) }));
    }
    if (action === 'allow') {
      const { options, positionals } = parseArgs(rest, ['login']);
      if (positionals.length !== 1 || !options.login) usage('apc site allow SITE --login REF');
      return reply(runtime.allow(positionals[0], { login: options.login }));
    }
    if (action === 'list') { if (rest.length) usage('apc site list takes no arguments'); return reply(runtime.list()); }
    if (action === 'drafts') { if (rest.length) usage('apc site drafts takes no arguments'); return reply(runtime.taskDrafts()); }
    if (action === 'serve') {
      const { options: serveOptions, positionals: extra } = parseArgs(rest, ['socket', 'mode']);
      if (!serveOptions.socket || extra.length) usage('apc site serve --socket PATH');
      if (serveOptions.mode !== undefined && !['600', '660'].includes(serveOptions.mode)) usage('--mode is 600 or 660');
      runtime.close?.();
      runtime = null;
      const { startSiteServer } = await import('./apc-mapped-site-server.mjs');
      const served = await startSiteServer({ socketPath: path.resolve(serveOptions.socket), mode: serveOptions.mode === '660' ? 0o660 : 0o600, runtimeFactory });
      reply({ ok: true, serving: path.resolve(serveOptions.socket) });
      await new Promise(resolve => { for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, resolve); });
      await served.close();
      return 0;
    }
    const { options, positionals } = parseArgs(rest, ['login', 'input', 'input-file', 'out', 'url', 'method', 'data', 'challenge', 'name', 'draft'], ['otp-stdin', 'no-signin', 'again'], ['header']);
    const site = positionals[0];
    if (!site) usage(`apc site ${action} SITE`);
    const login = options.login ?? null;
    if (action === 'show') return reply(runtime.show(site));
    if (action === 'draft') return reply(runtime.taskDraft(site, { login, draft: options.draft ?? null }));
    if (action === 'add-draft') return reply(runtime.addTaskDraft(site, { login, draft: options.draft ?? null, name: options.name ?? null }));
    if (action === 'remove') return reply(runtime.remove(site));
    if (action === 'status') return reply(runtime.status(site, { login }));
    if (action === 'signout') return reply(await runtime.signOut(site, { login }));
    if (action === 'clear') {
      if (!isPerson()) usage('apc site clear is for a person at an interactive terminal');
      return reply(await runtime.clearLatch(site, { login }));
    }
    if (action === 'signin') {
      let otp = null;
      if (options['otp-stdin']) { otp = readOtp(); if (!/^[A-Za-z0-9-]{3,32}$/u.test(otp)) usage('the code on stdin is 3 to 32 letters or digits'); }
      const challenge = options.challenge === undefined ? null : String(options.challenge);
      if (challenge !== null && !/^[A-Za-z0-9_-]{8,64}$/u.test(challenge)) usage('--challenge is the reference the ask gave (8 to 64 letters, digits, - or _)');
      return reply(await runtime.signIn(site, { login, otp, challenge }));
    }
    if (action === 'run') {
      const operation = positionals[1];
      if (!operation || positionals.length > 2) usage('apc site run SITE OPERATION');
      if (options.input !== undefined && options['input-file'] !== undefined) usage('pass --input or --input-file, not both');
      let input = {};
      try {
        if (options.input !== undefined) input = JSON.parse(options.input);
        if (options['input-file'] !== undefined) input = JSON.parse(readFileSync(path.resolve(options['input-file']), 'utf8'));
      } catch { usage('--input is a JSON object'); }
      const preflight = runtime.preflight(site, operation, input, { login });
      let guard = null;
      if (preflight.operation.kind === 'write') {
        guard = runtime.beginAgentWrite(site, preflight.chosen, operation, input, { again: options.again === true });
        if (guard?.refused) return reply(guard.refused);
      }
      let result;
      try {
        result = await runtime.run(site, operation, input, { login, autoSignIn: !options['no-signin'], guardWrites: preflight.operation.kind === 'write', again: options.again === true, ...(guard?.guard?.token ? { guardToken: guard.guard.token } : {}) });
      } catch (error) {
        if (guard) runtime.settleAgentWrite(guard, { outcome: 'unknown' });
        throw error;
      }
      if (guard) runtime.settleAgentWrite(guard, result);
      if (result.document) {
        const { bytes, ...document } = result.document;
        if (options.out) { writeNewFile(options.out, bytes); return reply({ ...result, document: { ...document, path: path.resolve(options.out) } }); }
        return reply({ ...result, document: { ...document, base64: bytes.toString('base64') } });
      }
      return reply(result);
    }
    if (action === 'send') {
      if (!options.url) usage('apc site send SITE --url URL');
      const headers = {};
      for (const line of options.header ?? []) {
        const match = /^([A-Za-z0-9-]{1,64}):[ \t]*(.*)$/u.exec(line);
        if (!match) usage('--header takes "Name: value"');
        headers[match[1]] = match[2];
      }
      return reply(await runtime.send(site, { method: options.method ?? 'GET', url: options.url, headers, body: options.data ?? null }, { login }));
    }
    usage(`unknown action ${action} (apc site help)`);
  } catch (error) {
    if (error instanceof Usage) return reply({ ok: false, error: 'usage', message: error.message });
    if (error instanceof SiteMapError || error instanceof SiteRuntimeError) return reply({ ok: false, error: error.code, message: error.message });
    if (error?.code === 'EEXIST') return reply({ ok: false, error: 'out_exists', message: 'the --out file already exists' });
    throw error;
  } finally {
    runtime?.close?.();
  }
  return 1;
}
