// Mapped sites: `apc site` — install a mapped site and run it without a browser. Every reply is one JSON line.
// The vault's values are released through the same gates as `apc credentials fill --target http` (the broker's release
// mode, a site lock, Site binding), for one request URL at a time, and the release is written to the credential audit.
import { closeSync, lstatSync, openSync, readFileSync, readSync, writeSync, fsyncSync, appendFileSync } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

import { createSiteRuntime, SiteRuntimeError } from './apc-mapped-site-runtime.mjs';
import { SiteMapError } from './pure/mapped-site.mjs';
import { autoMapStateDirectory } from './apc-auto-map-paths.mjs';

export const SITE_USAGE = `
apc site — mapped sites without a browser

  apc site add FILE.yaml|FILE.json [--login keevault://REF] [--bind NAME=VALUE]...   install or update a site map
  apc site bind SITE --login REF (--bind NAME=VALUE... | --bind-file FILE.json)   the facts enrolled with a login
  apc site allow SITE --login REF                              let a site use one more of the vault's logins
  apc site list | show SITE | remove SITE
  apc site signin SITE [--login REF] [--otp-stdin]            sign in without a browser, with the vault's values
  apc site run SITE OPERATION [--input JSON | --input-file FILE] [--login REF] [--no-signin] [--out FILE]
  apc site send SITE --url URL [--method GET] [--header 'Name: value']... [--data TEXT] [--login REF]
  apc site status SITE [--login REF] | signout SITE [--login REF]
  apc site clear SITE [--login REF]                           a person clears a latched stop (interactive terminal)
  apc site serve --socket PATH [--mode 600|660]                serve run/signin/status/list/show on a local unix socket

Environment: APC_MAPPED_SITES_DIR (session store), APC_MAPPED_SITES_PROXY (http://host:port CONNECT egress proxy).

The map names every origin APC may contact and the origins that may receive the vault's values; nothing else is ever
contacted. Cookies and captured tokens stay in APC's encrypted session store and never appear in any reply. Outcomes:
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
export function vaultCredentialSource({ openVault = null, brokerSettings = null, auditDir = null, environment = process.env } = {}) {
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
  return {
    async describe(login) {
      const { cli } = await deps();
      const entry = await entryFor(login, cli);
      return { revision: createHash('sha256').update(JSON.stringify({ modifiedAt: entry.modifiedAt, fields: entry.fields.map(field => field.label) })).digest('hex').slice(0, 16) };
    },
    async release(login, label, url) {
      const { cli, http, releaseBrokerValue } = await deps();
      settings ??= await (brokerSettings ?? (async () => (await import('./apc-settings.mjs')).loadApcSettings().broker))();
      const gate = cli.releaseModeGate(settings);
      if (gate && !gate.allowed) fail(gate.error);
      const unsafe = http.unsafeEnvironment(environment);
      if (unsafe) fail('environment_unsafe');
      const entry = await entryFor(login, cli);
      if (!entry.fields.some(field => field.label === label)) fail('field_absent');
      const destination = new URL(url);
      const terminal = cli.terminalReleaseGate(settings, entry, destination.origin);
      if (!terminal.allowed) fail(terminal.error);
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
    const { options, positionals } = parseArgs(rest, ['login', 'input', 'input-file', 'out', 'url', 'method', 'data'], ['otp-stdin', 'no-signin'], ['header']);
    const site = positionals[0];
    if (!site) usage(`apc site ${action} SITE`);
    const login = options.login ?? null;
    if (action === 'show') return reply(runtime.show(site));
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
      return reply(await runtime.signIn(site, { login, otp }));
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
      const result = await runtime.run(site, operation, input, { login, autoSignIn: !options['no-signin'] });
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
