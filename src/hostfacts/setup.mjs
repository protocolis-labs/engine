// Explicit opt-in installer. Importing this module never installs or starts a host.
import { readFileSync, existsSync, lstatSync, mkdirSync, writeFileSync, renameSync, unlinkSync, readdirSync, rmdirSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import yaml from 'js-yaml';
import { HOSTS, atomicWrite, privateDirectory } from './common.mjs';
import { installationDirectory, installationReceiptPath, readInstallationReceipt, INSTALLATION_MARKER } from './installation.mjs';
import { readFacts } from './reader.mjs';
import { hostfactsDir } from './paths.mjs';
import { CODEX_EVENTS } from './codex-hook.mjs';
const MARK = INSTALLATION_MARKER;
const here = path.dirname(fileURLToPath(import.meta.url));
const claudeEvents = ['SessionStart', 'PostModelSwitch', 'PreToolUse', 'SubagentStart', 'SubagentStop', 'StopFailure'];
const read = file => { try { if (!lstatSync(file).isFile()) throw Error(`Not a regular file: ${file}`); return readFileSync(file, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };
const object = value => Boolean(value && typeof value === 'object' && !Array.isArray(value));
const json = text => { const value = text === null ? {} : JSON.parse(text); if (!object(value)) throw Error('Expected config object'); return value; };
const quote = (value, platform) => {
  if (platform === 'win32') { if (/["%\r\n]/.test(value)) throw Error('Unsupported Windows command path'); return `"${value}"`; }
  return `'${value.replaceAll("'", "'\\''")}'`;
};
export function hostPaths(host, { env = process.env, home = homedir(), platform = process.platform, cwd = process.cwd(), global = false } = {}) {
  const p = platform === 'win32' ? path.win32 : path.posix;
  // Inherited host profile variables must not silently turn a project install
  // into a user-wide hook. Only an explicit global opt-in uses those variables.
  if (!global) {
    const root = p.resolve(cwd);
    if (host === 'claude-code') return { config: p.join(root, '.claude', 'settings.json') };
    if (host === 'codex') return { config: p.join(root, '.codex', 'hooks.json') };
    if (host === 'opencode') return { config: p.join(root, 'opencode.json'), plugin: p.join(root, '.opencode', `${MARK}.mjs`) };
    return { config: p.join(root, '.hermes', 'config.yaml'), plugin: p.join(root, '.hermes', 'plugins', MARK, '__init__.py'), manifest: p.join(root, '.hermes', 'plugins', MARK, 'plugin.yaml') };
  }
  if (host === 'claude-code') return { config: p.join(env.CLAUDE_CONFIG_DIR || p.join(home, '.claude'), 'settings.json') };
  if (host === 'codex') return { config: p.join(env.CODEX_HOME || p.join(home, '.codex'), 'hooks.json') };
  if (host === 'opencode') {
    const root = env.OPENCODE_CONFIG_DIR || p.join(env.XDG_CONFIG_HOME || p.join(home, '.config'), 'opencode');
    return { config: p.join(root, 'opencode.json'), plugin: p.join(root, `${MARK}.mjs`) };
  }
  const raw = env.HERMES_HOME;
  const expanded = raw?.replace(/^~(?=[/\\]|$)/, home).replace(/\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([^%]+)%/g, (full, a, b, c) => env[a ?? b ?? c] ?? full);
  const root = expanded || (platform === 'win32' ? p.join(env.LOCALAPPDATA?.trim() || p.join(home, 'AppData', 'Local'), 'hermes') : p.join(home, '.hermes'));
  if (!p.isAbsolute(root)) throw Error('HERMES_HOME must resolve to an absolute path');
  return { config: p.join(root, 'config.yaml'), plugin: p.join(root, 'plugins', MARK, '__init__.py'), manifest: p.join(root, 'plugins', MARK, 'plugin.yaml') };
}
function hookCommand(host, options) {
  const platform = options.platform ?? process.platform;
  return `${quote(options.node ?? process.execPath, platform)} ${quote(path.join(here, `${host}-hook.mjs`), platform)} --${MARK}`;
}
// A matching suffix or documentation marker is not ownership. Match the exact
// command and hook shape that this checkout installs.
const ownedHook = (hook, host, options) => object(hook) && Object.keys(hook).length === 2 && hook.type === 'command' && hook.command === hookCommand(host, options);
function validateHooks(config) {
  if (config.hooks !== undefined && !object(config.hooks)) throw Error('Expected hooks object');
  for (const [event, groups] of Object.entries(config.hooks ?? {})) {
    if (!Array.isArray(groups)) throw Error(`Expected hook groups for ${event}`);
    for (const group of groups) {
      if (!object(group) || !Array.isArray(group.hooks) || (group.matcher !== undefined && typeof group.matcher !== 'string')) throw Error(`Invalid hook group for ${event}`);
      for (const hook of group.hooks) {
        if (!object(hook) || typeof hook.type !== 'string' || (hook.type === 'command' && typeof hook.command !== 'string')) throw Error(`Invalid hook entry for ${event}`);
      }
    }
  }
}
function stringList(value, name) {
  if (value !== undefined && (!Array.isArray(value) || value.some(item => typeof item !== 'string' || !item.length))) throw Error(`Expected ${name} list of strings`);
}
function pluginContents(host, options) {
  if (host === 'opencode') return { plugin: `// ${MARK}\nexport { default } from ${JSON.stringify(pathToFileURL(path.join(here, 'opencode-plugin.mjs')).href)};\n` };
  return {
    plugin: readFileSync(path.join(here, 'hermes_plugin.py'), 'utf8')
      .replace('"__APC_HOSTFACTS_NODE__"', JSON.stringify(options.node ?? process.execPath))
      .replace('"__APC_HOSTFACTS_BRIDGE__"', JSON.stringify(path.join(here, 'hermes-hook.mjs'))),
    manifest: `# ${MARK}\nname: ${MARK}\nversion: "1.0.0"\ndescription: Optional content-free APC host facts\nprovides_hooks: [pre_api_request, post_api_request, api_request_error, subagent_start, subagent_stop]\n`,
  };
}
function hooksConfig(host, original, uninstall, options) {
  const config = json(original), events = host === 'codex' ? CODEX_EVENTS : claudeEvents;
  validateHooks(config);
  const hooks = { ...(config.hooks ?? {}) };
  for (const event of events) {
    if (hooks[event] !== undefined && !Array.isArray(hooks[event])) throw Error('Expected hook groups');
    const groups = [];
    for (const group of hooks[event] ?? []) {
      if (!object(group) || !Array.isArray(group.hooks)) throw Error('Invalid hook group');
      const remaining = group.hooks.filter(hook => !ownedHook(hook, host, options));
      if (remaining.length || group.hooks.length === 0) groups.push({ ...group, hooks: remaining });
    }
    if (!uninstall) groups.push({ ...(event === 'PreToolUse' ? { matcher: host === 'claude-code' ? 'Bash' : 'Bash|exec_command|shell|shell_command' } : {}), hooks: [{ type: 'command', command: hookCommand(host, options) }] });
    if (groups.length) hooks[event] = groups; else delete hooks[event];
  }
  if (Object.keys(hooks).length) config.hooks = hooks; else delete config.hooks;
  return `${JSON.stringify(config, null, 2)}\n`;
}
function hermesConfig(original, uninstall) {
  const config = original === null ? {} : yaml.load(original) ?? {};
  if (!object(config) || (config.plugins !== undefined && !object(config.plugins))) throw Error('Expected Hermes config mapping');
  const plugins = { ...(config.plugins ?? {}) };
  stringList(plugins.enabled, 'plugins.enabled');
  stringList(plugins.disabled, 'plugins.disabled');
  if (!uninstall && plugins.disabled?.includes(MARK)) throw Error('Hermes explicitly disables apc-hostfacts-v1; leaving configuration untouched');
  const enabled = (plugins.enabled ?? []).filter(name => name !== MARK);
  if (!uninstall) enabled.push(MARK);
  if (enabled.length) plugins.enabled = enabled; else delete plugins.enabled;
  // Replace only the top-level plugins stanza; all other bytes, including comments, survive.
  const text = original ?? '';
  const match = /^plugins:[^\n]*(?:\n(?:[ \t]+[^\n]*|[ \t]*))*\n?/m.exec(text);
  if (config.plugins !== undefined && !match) throw Error('Unsupported Hermes YAML form; no changes written');
  const stanza = Object.keys(plugins).length ? yaml.dump({ plugins }, { lineWidth: -1 }) : '';
  const result = match ? text.slice(0, match.index) + stanza + text.slice(match.index + match[0].length) : text + (text && !text.endsWith('\n') ? '\n' : '') + stanza;
  const check = yaml.load(result) ?? {};
  for (const [key, value] of Object.entries(config)) if (key !== 'plugins' && JSON.stringify(check[key]) !== JSON.stringify(value)) throw Error('Cannot preserve unrelated YAML keys');
  return result;
}
function emptyShape(host, before) {
  const config = host === 'hermes' ? yaml.load(before ?? '') ?? {} : json(before);
  if (host === 'opencode') return { plugin: Array.isArray(config.plugin) && config.plugin.length === 0 };
  if (host === 'hermes') return { plugins: object(config.plugins) && Object.keys(config.plugins).length === 0, enabled: Array.isArray(config.plugins?.enabled) && config.plugins.enabled.length === 0 };
  return { hooks: object(config.hooks) && Object.keys(config.hooks).length === 0, events: Object.entries(config.hooks ?? {}).filter(([, v]) => Array.isArray(v) && v.length === 0).map(([k]) => k) };
}
function changesFor(host, options) {
  const locations = hostPaths(host, options), uninstall = options.uninstall === true, changes = [];
  const before = read(locations.config);
  const receiptPath = `${locations.config}.${MARK}.json`, receiptText = read(receiptPath);
  const receipt = receiptText === null ? null : json(receiptText);
  if (receipt) {
    const shape = receipt.emptyShape;
    // R1 omitted the optional hooks/plugins boolean when the container was absent.
    // Accept that exact historical shape as well as the explicit R2 booleans.
    const validShape = object(shape) && (host === 'opencode'
      ? Object.keys(shape).length === 1 && typeof shape.plugin === 'boolean'
      : host === 'hermes'
        ? Object.keys(shape).every(key => ['plugins', 'enabled'].includes(key)) && (shape.plugins === undefined || typeof shape.plugins === 'boolean') && typeof shape.enabled === 'boolean'
        : Object.keys(shape).every(key => ['hooks', 'events'].includes(key)) && (shape.hooks === undefined || typeof shape.hooks === 'boolean') && Array.isArray(shape.events) && shape.events.every(event => typeof event === 'string'));
    if (Object.keys(receipt).length !== 3 || receipt.marker !== MARK || typeof receipt.configExisted !== 'boolean' || !validShape) throw Error('Invalid adapter ownership receipt');
  }
  if (host === 'claude-code' || host === 'codex') changes.push({ path: locations.config, before, content: hooksConfig(host, before, uninstall, options) });
  else if (host === 'opencode') {
    const config = json(before), url = pathToFileURL(locations.plugin).href;
    stringList(config.plugin, 'plugin');
    const plugins = (config.plugin ?? []).filter(item => item !== url);
    if (!uninstall) plugins.push(url);
    if (plugins.length) config.plugin = plugins; else delete config.plugin;
    changes.push({ path: locations.config, before, content: `${JSON.stringify(config, null, 2)}\n` });
    const content = pluginContents(host, options).plugin;
    changes.push({ path: locations.plugin, before: read(locations.plugin), content: uninstall ? null : content, expectedOwned: content });
  } else {
    changes.push({ path: locations.config, before, content: hermesConfig(before, uninstall) });
    for (const [key, content] of Object.entries(pluginContents(host, options))) changes.push({ path: locations[key], before: read(locations[key]), content: uninstall ? null : content, expectedOwned: content });
  }
  // Exact generated file contents include both the marker and installed shape.
  for (const change of changes) if (change.expectedOwned !== undefined && change.before !== null && change.before !== change.expectedOwned) throw Error(`Refusing to replace unowned file: ${change.path}`);
  if (uninstall && receipt?.emptyShape) {
    const change = changes.find(c => c.path === locations.config), shape = receipt.emptyShape;
    if (host === 'hermes') {
      const value = yaml.load(change.content) ?? {};
      if (shape.enabled && value.plugins?.enabled === undefined) { value.plugins ??= {}; value.plugins.enabled = []; }
      if (shape.plugins && value.plugins === undefined) value.plugins = {};
      const match = /^plugins:[^\n]*(?:\n(?:[ \t]+[^\n]*|[ \t]*))*\n?/m.exec(change.content);
      if (value.plugins) { const stanza = yaml.dump({ plugins: value.plugins }, { lineWidth: -1 }); change.content = match ? change.content.slice(0, match.index) + stanza + change.content.slice(match.index + match[0].length) : change.content + stanza; }
    } else {
      const value = JSON.parse(change.content);
      if (shape.plugin && value.plugin === undefined) value.plugin = [];
      if (shape.hooks && value.hooks === undefined) value.hooks = {};
      for (const event of shape.events ?? []) { value.hooks ??= {}; value.hooks[event] ??= []; }
      change.content = `${JSON.stringify(value, null, 2)}\n`;
    }
  }
  if (uninstall && receipt?.configExisted === false) {
    const configChange = changes.find(change => change.path === locations.config);
    const value = host === 'hermes' ? yaml.load(configChange.content) ?? {} : JSON.parse(configChange.content);
    if (object(value) && !Object.keys(value).length) configChange.content = null;
  }
  changes.push({ path: receiptPath, before: receiptText, content: uninstall ? null : receiptText ?? `${JSON.stringify({ marker: MARK, configExisted: before !== null, emptyShape: emptyShape(host, before) })}\n` });
  const installPath = installationReceiptPath(host, options), installBefore = read(installPath);
  if (installBefore !== null && readInstallationReceipt(host, options)?.configPath !== locations.config)
    throw Error('Invalid or foreign installation receipt; use its original configuration scope');
  changes.push({ path: installPath, before: installBefore,
    content: uninstall ? null : `${JSON.stringify({ marker: MARK, configPath: locations.config })}\n`, installation: true });
  return changes.filter(c => c.before !== c.content && !(uninstall && c.before === null)).map(c => ({ ...c, mode: c.before === null ? 0o600 : lstatSync(c.path).mode & 0o777 }));
}
function publish(change) {
  if (change.content === null) { unlinkSync(change.path); return; }
  if (change.installation) {
    const created = privateDirectory(path.dirname(change.path));
    try { atomicWrite(change.path, JSON.parse(change.content)); }
    catch (error) {
      for (const directory of created.reverse()) { try { rmdirSync(directory); } catch {} }
      throw error;
    }
    return;
  }
  mkdirSync(path.dirname(change.path), { recursive: true, mode: 0o700 });
  const temp = `${change.path}.${randomUUID()}.tmp`;
  try { writeFileSync(temp, change.content, { flag: 'wx', mode: change.mode ?? 0o600 }); renameSync(temp, change.path); }
  finally { if (existsSync(temp)) unlinkSync(temp); }
}
export function setupHooks(host, options = {}) {
  if (!HOSTS.includes(host)) throw Error(`Unknown host: ${host}`);
  const changes = changesFor(host, options); // Entire plan validates before the first mutation.
  if (!options.dryRun) {
    for (const change of changes) { if (read(change.path) !== change.before) throw Error('Configuration changed during setup; retry'); }
    const applied = [];
    try { for (const change of changes) { publish(change); applied.push(change); } }
    catch (error) {
      for (const change of applied.reverse()) publish({ ...change, content: change.before });
      throw error;
    }
    if (options.uninstall) { try { rmdirSync(installationDirectory(options)); } catch {} }
    if (options.uninstall && host === 'hermes') { try { rmdirSync(path.dirname(hostPaths(host, options).plugin)); } catch {} }
  }
  return changes.map(({ path: file, content }) => ({ path: file, content }));
}
export function hookStatus(options = {}) {
  const now = options.now ?? Date.now();
  const receipts = new Map(HOSTS.map(host => [host, readInstallationReceipt(host, options)]));
  let files = [];
  if ([...receipts.values()].some(Boolean)) {
    try { const root = hostfactsDir(options); files = readdirSync(root).filter(n => /^[a-f0-9]{64}\.json$/.test(n)).map(n => readFacts(path.join(root, n), { ...options, now })).filter(f => f && receipts.get(f.host)); } catch {}
  }
  return HOSTS.map(host => {
    let installed = false, error = null, configPath;
    try {
      const locations = hostPaths(host, options), configText = read(locations.config);
      configPath = locations.config;
      if (host === 'claude-code' || host === 'codex') { const cfg = json(configText); validateHooks(cfg); installed = (host === 'codex' ? CODEX_EVENTS : claudeEvents).every(event => cfg.hooks?.[event]?.some(group => group.hooks.some(hook => ownedHook(hook, host, options)))); }
      else if (host === 'opencode') { const cfg = json(configText); stringList(cfg.plugin, 'plugin'); installed = cfg.plugin?.includes(pathToFileURL(locations.plugin).href) && (read(locations.plugin) === pluginContents(host, options).plugin); }
      else { const cfg = yaml.load(configText ?? '') ?? {}; if (!object(cfg) || (cfg.plugins !== undefined && !object(cfg.plugins))) throw Error('Expected Hermes config mapping'); stringList(cfg.plugins?.enabled, 'plugins.enabled'); stringList(cfg.plugins?.disabled, 'plugins.disabled'); installed = cfg.plugins?.enabled?.includes(MARK) && !cfg.plugins?.disabled?.includes(MARK) && (read(locations.plugin) === pluginContents(host, options).plugin) && (read(locations.manifest) === pluginContents(host, options).manifest); }
    } catch { error = 'invalid or unreadable configuration'; }
    const dates = files.filter(f => f?.schema === 'apc-hostfacts.v1' && f.host === host).map(f => Date.parse(f.updatedAt));
    const newestAgeSeconds = dates.length ? Math.max(0, Math.floor((now - Math.max(...dates)) / 1000)) : null;
    const receipt = receipts.get(host);
    return { host, installed: Boolean(installed && receipt?.configPath === configPath),
      receipt, receiptPath: installationReceiptPath(host, options), newestAgeSeconds,
      factsRecent: newestAgeSeconds !== null && newestAgeSeconds <= 1800, ...(error ? { error } : {}) };
  });
}
export async function runSetupHooks(argv) {
  let host, dryRun = false, uninstall = false, status = false, global = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--host' && !host && HOSTS.includes(argv[i + 1])) host = argv[++i];
    else if (argv[i] === '--dry-run' && !dryRun) dryRun = true;
    else if (argv[i] === '--uninstall' && !uninstall) uninstall = true;
    else if (argv[i] === '--status' && !status) status = true;
    else if (argv[i] === '--global' && !global) global = true;
    else throw Error('Usage: apc setup hooks --host <claude-code|codex|opencode|hermes> [--dry-run] [--uninstall] [--status] [--global] (default: current project)');
  }
  if (status) { if (dryRun || uninstall) throw Error('--status cannot be combined with changes'); process.stdout.write(`${JSON.stringify(hookStatus({ global }), null, 2)}\n`); return 0; }
  if (!host) throw Error('--host is required');
  const changes = setupHooks(host, { dryRun, uninstall, global });
  for (const change of changes) process.stdout.write(dryRun ? `${change.path}\n${change.content ?? '(remove)\n'}` : `${uninstall ? 'Removed adapter entries from' : 'Installed adapter entries in'} ${change.path}\n`);
  if (!changes.length) process.stdout.write('No changes.\n');
  if (host === 'hermes' && !global && !uninstall) process.stdout.write(`Project profile: launch Hermes with HERMES_HOME=${path.dirname(hostPaths(host).config)} (quote the path in your shell); Hermes does not discover project profiles automatically.\n`);
  if (dryRun) process.stdout.write('Command binding: cd x && apc status and printf data | apc status remain session-bound (shared tier). Write the apc call as its own command (run cd x separately, then apc status without a pipeline) for call binding where supported.\n');
  return 0;
}
