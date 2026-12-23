// Path policy only: no direct settings/state IO, directory creation or migration.
// resolveApcPaths probes packageRoot/work once per process. The legacy adapter deliberately
// does not activate installed-layout or alias changes during P1-prep.
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { keepsWorkInside } from './engine-home.mjs';

const repositoryRoot = path.resolve(import.meta.dirname, '..');
const pathTools = platform => platform === 'win32' ? path.win32 : path.posix;
const valueOf = value => typeof value === 'function' ? value() : value;

// Settings use CONFIG locations, independently of engine/broker STATE roots.
export function resolveApcSettingsPath({ env = process.env, platform = process.platform, home = homedir } = {}) {
  const tools = pathTools(platform);
  const override = typeof env?.APC_SETTINGS_ROOT === 'string' && env.APC_SETTINGS_ROOT.trim() !== ''
    ? env.APC_SETTINGS_ROOT : null;
  let directory;
  if (override !== null) directory = override;
  else if (platform === 'darwin') directory = tools.join(valueOf(home), 'Library', 'Application Support', 'apc');
  else if (platform === 'win32') directory = tools.join(env?.APPDATA || valueOf(home), 'apc');
  else {
    const xdg = platform === 'linux' ? env?.XDG_CONFIG_HOME : undefined;
    directory = typeof xdg === 'string' && xdg !== '' && tools.isAbsolute(xdg)
      ? tools.join(xdg, 'apc') : tools.join(valueOf(home), '.config', 'apc');
  }
  return tools.join(directory, 'settings.json');
}

// The ONE Camoufox install directory (setup, doctor, the receipt, the launch):
// camoufox-js/pkgman's truthy override and its Windows home-based cache (not
// LOCALAPPDATA) and Linux cache; on macOS Application Support, which macOS never
// purges (camoufox-js's own default there is Caches, so the launch tells it:
// prepareCamoufoxLaunch in apc-camoufox-launch.mjs). Merely reporting this never
// imports its downloader or probes an installed browser.
export function camoufoxDir({ env = process.env, platform = process.platform, home = homedir, cwd } = {}) {
  const tools = pathTools(platform);
  if (env.CAMOUFOX_INSTALL_DIR) {
    return cwd === undefined ? tools.resolve(env.CAMOUFOX_INSTALL_DIR) : tools.resolve(valueOf(cwd), env.CAMOUFOX_INSTALL_DIR);
  }
  if (platform === 'win32') return tools.join(valueOf(home), 'AppData', 'Local', 'camoufox', 'camoufox', 'Cache');
  if (platform === 'darwin') return tools.join(valueOf(home), 'Library', 'Application Support', 'camoufox');
  return tools.join(valueOf(home), '.cache', 'camoufox');
}

// The macOS default before 0.10.5 (camoufox-js 0.12.0's own default, which macOS
// may purge under low disk), found from the home directory, and only when
// `directory` is that home's default location: an override has none.
export function previousCamoufoxDir({ directory, platform = process.platform, env = process.env, home = homedir } = {}) {
  if (platform !== 'darwin' || env?.CAMOUFOX_INSTALL_DIR) return null;
  const base = valueOf(home);
  if (typeof base !== 'string' || !base
    || directory !== path.posix.join(base, 'Library', 'Application Support', 'camoufox')) return null;
  return path.posix.join(base, 'Library', 'Caches', 'camoufox');
}

// KNOWLEDGE32: what was asked for (the env wins over the setting), or null. The rule that decides whether this process may
// use it (a harness or a test may not) is the failure log's pure policy, which this module cannot import: its source is
// also loaded alone. src/apc-knowledge.mjs joins the two, and hands the decided root back here as `knowledgeHome`.
export function requestedKnowledgeRoot({ env = process.env, settings = {} } = {}) {
  const fromEnv = env?.APC_KNOWLEDGE_ROOT;
  if (typeof fromEnv === 'string' && fromEnv.trim() !== '') return fromEnv;
  const configured = valueOf(settings)?.engine?.knowledgeRoot;
  return typeof configured === 'string' && configured !== '' ? configured : null;
}

/** A session scope's place under the knowledge root: the same relative place it has under the state root. */
export function knowledgeScopeRoot({ knowledgeHome, stateRoot, sessionScopeRoot, platform = process.platform }) {
  const tools = pathTools(platform);
  return tools.join(knowledgeHome, tools.relative(stateRoot, sessionScopeRoot));
}

function pathsFor({ env, platform, home, packageRoot, settings, label, knowledgeHome = null, inside = () => true }, legacy, aliases) {
  const tools = pathTools(platform);
  const workRoot = () => tools.join(packageRoot, 'work');
  const userRoot = () => platform === 'darwin' ? tools.join(valueOf(home), 'Library', 'Application Support', 'apc')
    : platform === 'win32' ? tools.join(env.LOCALAPPDATA || tools.join(valueOf(home), 'AppData', 'Local'), 'apc')
      : tools.join(env.XDG_STATE_HOME || tools.join(valueOf(home), '.local', 'state'), 'apc');
  const defaultRoot = () => legacy && inside() ? workRoot() : userRoot();
  const explicitRoot = () => aliases ? env.EXP239_STATE_ROOT ?? env.APC_STATE_ROOT : env.EXP239_STATE_ROOT;
  // Each getter evaluates only its own historical dependencies. In particular,
  // raw broker/relay paths must not resolve an unrelated engine root (or cwd).
  return {
    get settingsFile() { return resolveApcSettingsPath({ env, platform, home }); },
    get failureLogRoot() { return tools.join(knowledgeHome ?? userRoot(), 'failure-log.noindex'); },
    get browserCacheDir() { return tools.join(defaultRoot(), 'browser-kernel-b0'); },
    get camoufoxDir() { return camoufoxDir({ env, platform, home }); },
    get engineStateRoot() { return explicitRoot() ?? valueOf(settings)?.engine?.stateRoot ?? defaultRoot(); },
    get stateRoot() { return tools.resolve(this.engineStateRoot); },
    get sessionLabel() {
      return `${label === undefined ? env.APC_SESSION_LABEL ?? 'default' : label}`
        .normalize('NFKC').replace(/[^A-Za-z0-9._-]+/gu, '-').slice(0, 48) || 'default';
    },
    get sessionScopeRoot() {
      const stateRoot = this.stateRoot;
      const sessionLabel = this.sessionLabel;
      return sessionLabel === 'default' ? stateRoot : tools.join(stateRoot, 'labels', sessionLabel);
    },
    get sessionsRoot() { return env.EXP239_SESSIONS_ROOT ?? tools.join(defaultRoot(), 'warm-sessions'); },
    get cliSessionsRoot() { return tools.resolve(this.sessionsRoot); },
    get cookiesRoot() { return tools.join(this.sessionScopeRoot, 'warm-session-state'); },
    get cookieStatePath() { return tools.join(this.cookiesRoot, 'cookies.json'); },
    get identityRoot() {
      return tools.resolve(env.APC_IDENTITY_STATE_ROOT ?? tools.join(this.engineStateRoot, 'identity-kernel'));
    },
    get ownerIdentityRoot() {
      return tools.resolve(env.APC_IDENTITY_STATE_ROOT ?? tools.join(this.stateRoot, 'identity-kernel'));
    },
    get brokerRoot() {
      return env.APC_BROKER_STATE_ROOT ?? (legacy
        ? tools.join(valueOf(home), platform === 'darwin' ? 'Library/Application Support/apc/broker' : '.local/state/apc/broker')
        : tools.join(userRoot(), 'broker'));
    },
    // Vault/CLI used interpolation, not join: retain mixed separators and
    // non-normalized home strings in legacy mode too.
    get brokerLiteralRoot() {
      return env.APC_BROKER_STATE_ROOT ?? (legacy
        ? `${valueOf(home)}/${platform === 'darwin' ? 'Library/Application Support/apc/broker' : '.local/state/apc/broker'}`
        : tools.join(userRoot(), 'broker'));
    },
    get brokerCookiePath() {
      return env.APC_BROKER_STATE_ROOT
        ? tools.join(env.APC_BROKER_STATE_ROOT, 'cookies.json')
        : tools.resolve(defaultRoot(), 'warm-session-state', 'cookies.json');
    },
    // Enrollment's historical fallback ignores platform and broker overrides.
    get enrollmentVaultPath() { return tools.join(valueOf(home), 'Library/Application Support/apc/broker/vault.kdbx'); },
  };
}

export function resolveLegacyApcPaths({ env = process.env, platform = process.platform, home = homedir,
  packageRoot = repositoryRoot, settings = {}, label,
  inside = () => keepsWorkInside({ packageRoot, platform }) } = {}) {
  return pathsFor({ env, platform, home, packageRoot, settings, label, inside }, true, false);
}

// The activation entry point snapshots configuration without evaluating unrelated
// legacy dependencies. Memoize failures too: a failed field is never recomputed.
function keepFields(object) {
  for (const [key, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(object))) {
    if (!descriptor.get) continue;
    let evaluated = false, value, failure, failed = false;
    Object.defineProperty(object, key, { enumerable: descriptor.enumerable, get() {
      if (!evaluated) {
        evaluated = true;
        try { value = descriptor.get.call(object); }
        catch (error) { failed = true; failure = error; }
      }
      if (failed) throw failure;
      return value;
    } });
  }
  return object;
}

function usage(variable, reason) {
  throw Object.assign(new Error(`${variable}: ${reason}`), { code: 'usage_error', exitCode: 2 });
}

function checkedRoot(value, variable, tools, packageRoot, insideReason = 'must not be inside the package directory') {
  if (typeof value !== 'string' || !value.trim() || !tools.isAbsolute(value)) {
    usage(variable, 'must be a nonempty absolute directory');
  }
  const normalized = tools.normalize(value);
  if (normalized === tools.parse(normalized).root) usage(variable, 'must not be a filesystem root');
  const relative = tools.relative(packageRoot, normalized);
  if (!relative || (!tools.isAbsolute(relative) && relative !== '..' && !relative.startsWith(`..${tools.sep}`))) {
    usage(variable, insideReason);
  }
  return normalized;
}

function safeLabel(value, platform) {
  const original = `${value}`;
  if (!original.isWellFormed()) usage('APC_SESSION_LABEL', 'must be well-formed Unicode');
  const normalized = original.normalize('NFKC');
  const sanitized = normalized.replace(/[^A-Za-z0-9._-]+/gu, '-');
  if (sanitized === '.' || sanitized === '..') usage('APC_SESSION_LABEL', 'dot paths are not labels');
  if (platform === 'win32' && (/[. ]$/u.test(normalized)
    || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(normalized))) {
    usage('APC_SESSION_LABEL', 'Windows device names and trailing dots or spaces are not labels');
  }
  const foldCase = platform === 'win32' || platform === 'darwin';
  // Reserve the digest suffix namespace even for otherwise unchanged labels.
  if (/^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/u.test(original)
    && !/-[a-f0-9]{16}$/iu.test(original) && !(foldCase && /[A-Z]/u.test(original))) return original;
  let stem = sanitized.replace(/^[^A-Za-z0-9]+/u, '');
  if (foldCase) stem = stem.toLowerCase();
  stem = stem.slice(0, 47) || 'label';
  return `${stem}-${createHash('sha256').update(original, 'utf8').digest('hex').slice(0, 16)}`;
}

function activationSettingsPath({ env, platform, home }, tools, legacy) {
  const override = typeof env.APC_SETTINGS_ROOT === 'string' && env.APC_SETTINGS_ROOT.trim() !== ''
    ? env.APC_SETTINGS_ROOT : null;
  const absolute = name => typeof env[name] === 'string' && tools.isAbsolute(env[name]) ? env[name] : null;
  const directory = override ?? (platform === 'darwin'
    ? tools.join(valueOf(home), 'Library', 'Application Support', 'apc')
    : platform === 'win32'
      ? tools.join((legacy ? env.APPDATA : absolute('APPDATA')) || tools.join(valueOf(home), 'AppData', 'Roaming'), 'apc')
      : tools.join(absolute('XDG_CONFIG_HOME') || tools.join(valueOf(home), '.config'), 'apc'));
  return tools.join(directory, 'settings.json');
}

// Process lifetime layout decisions; tests may supply their own map and probe.
const processLayouts = new Map();

/** One operation's path policy; only the supplied settings loader may read settings.
 * Legacy adapter above is deliberately independent and remains nonmemoized.
 * identityOptions preserves the identity consumer's historical evaluation order.
 */
export function resolveApcPaths({ env = process.env, platform = process.platform, home = homedir,
  packageRoot = repositoryRoot, settings = {}, label, identityOptions, knowledgeHome = null,
  layoutDecisions = processLayouts, workExists = existsSync, cwd = () => process.cwd() } = {}) {
  const tools = pathTools(platform);
  env = { ...env };
  const normalizedRoot = tools.normalize(packageRoot);
  let absoluteRoot;
  try {
    if (tools.isAbsolute(normalizedRoot)) absoluteRoot = tools.resolve(normalizedRoot);
    else {
      const workingDirectory = valueOf(cwd);
      if (tools.isAbsolute(workingDirectory)) absoluteRoot = tools.resolve(workingDirectory, normalizedRoot);
    }
  } catch { /* An unavailable working directory must not create a shared relative key. */ }
  const layoutKey = absoluteRoot === undefined ? undefined
    : `${platform}:${platform === 'win32' || platform === 'darwin' ? absoluteRoot.toLowerCase() : absoluteRoot}`;
  const probeLayout = () => keepsWorkInside({ packageRoot, platform, exists: workExists });
  if (layoutKey !== undefined && !layoutDecisions.has(layoutKey)) layoutDecisions.set(layoutKey, probeLayout());
  const legacy = layoutKey === undefined ? probeLayout() : layoutDecisions.get(layoutKey);
  // C1: the new alias has no legacy empty/relative-root behavior to retain.
  if (env.APC_STATE_ROOT != null && (typeof env.APC_STATE_ROOT !== 'string'
    || !env.APC_STATE_ROOT.trim() || !tools.isAbsolute(env.APC_STATE_ROOT))) {
    usage('APC_STATE_ROOT', 'must be a nonempty absolute directory');
  }
  if (!legacy) {
    for (const name of ['APC_STATE_ROOT', 'EXP239_STATE_ROOT', 'EXP239_SESSIONS_ROOT',
      'APC_BROKER_STATE_ROOT', 'APC_IDENTITY_STATE_ROOT', 'APC_SETTINGS_ROOT']) {
      if (env[name] != null) env[name] = checkedRoot(env[name], name, tools, packageRoot);
    }
    const conventions = platform === 'win32' ? ['LOCALAPPDATA', 'APPDATA']
      : platform === 'darwin' ? [] : ['XDG_STATE_HOME', 'XDG_CONFIG_HOME'];
    for (const name of conventions) {
      if (typeof env[name] !== 'string' || !env[name].trim() || !tools.isAbsolute(env[name])) delete env[name];
      else env[name] = checkedRoot(env[name], name, tools, packageRoot);
    }
  }
  if (env.EXP239_STATE_ROOT != null && env.APC_STATE_ROOT != null
    && tools.resolve(env.EXP239_STATE_ROOT) !== tools.resolve(env.APC_STATE_ROOT)) {
    throw Object.assign(new Error('APC_STATE_ROOT and EXP239_STATE_ROOT resolve to different paths.'),
      { code: 'usage_error', exitCode: 2 });
  }
  Object.freeze(env);
  const suppliedSettings = settings;
  const readSettings = () => typeof suppliedSettings === 'function' ? suppliedSettings({ env, apcPaths: paths }) : suppliedSettings;
  const suppliedHome = home;
  const inputs = keepFields({
    get home() { return valueOf(suppliedHome); },
    get settings() { return { engine: { stateRoot: readSettings()?.engine?.stateRoot } }; },
  });
  // Activation only: one lazy home lookup, including its failure, across fields.
  home = () => inputs.home;
  settings = legacy ? readSettings : () => inputs.settings;
  const paths = pathsFor({ env, platform, home, packageRoot, settings, label, knowledgeHome }, legacy, true);
  const define = (name, get) => Object.defineProperty(paths, name, { enumerable: true, configurable: true, get });
  define('settingsFile', () => activationSettingsPath({ env, platform, home }, tools, legacy));
  if (identityOptions !== undefined && legacy) {
    const option = identityOptions.stateRoot;
    define('identityRoot', () => {
      const override = option ?? env.APC_IDENTITY_STATE_ROOT;
      if (override) return tools.resolve(override);
      const engineState = paths.engineStateRoot;
      return tools.resolve(override ?? tools.join(engineState, 'identity-kernel'));
    });
  }
  if (!legacy) {
    const sessionLabel = safeLabel(label === undefined ? env.APC_SESSION_LABEL ?? 'default' : label, platform);
    // A single retained default supplies every default state consumer.
    let userRoot;
    const defaultRoot = () => userRoot ??= platform === 'darwin'
      ? tools.join(valueOf(home), 'Library', 'Application Support', 'apc')
      : platform === 'win32'
        ? tools.join(env.LOCALAPPDATA || tools.join(valueOf(home), 'AppData', 'Local'), 'apc')
        : tools.join(env.XDG_STATE_HOME || tools.join(valueOf(home), '.local', 'state'), 'apc');
    define('engineStateRoot', () => {
      const selected = env.EXP239_STATE_ROOT ?? env.APC_STATE_ROOT ?? valueOf(settings)?.engine?.stateRoot;
      if (selected != null) return checkedRoot(selected, 'engine.stateRoot', tools, packageRoot);
      return checkedRoot(defaultRoot(), 'engine.stateRoot', tools, packageRoot,
        'installed inside its own data directory');
    });
    define('sessionLabel', () => sessionLabel);
    define('browserCacheDir', () => tools.join(paths.stateRoot, 'browser-kernel-b0'));
    define('sessionsRoot', () => env.EXP239_SESSIONS_ROOT ?? tools.join(paths.stateRoot, 'warm-sessions'));
    define('brokerRoot', () => env.APC_BROKER_STATE_ROOT ?? tools.join(paths.stateRoot, 'broker'));
    define('brokerLiteralRoot', () => paths.brokerRoot);
    define('brokerCookiePath', () => env.APC_BROKER_STATE_ROOT
      ? tools.join(paths.brokerRoot, 'cookies.json') : paths.cookieStatePath);
    define('enrollmentVaultPath', () => tools.join(paths.brokerRoot, 'vault.kdbx'));
    define('identityRoot', () => identityOptions?.stateRoot != null
      ? checkedRoot(identityOptions.stateRoot, 'stateRoot', tools, packageRoot)
      : env.APC_IDENTITY_STATE_ROOT ?? tools.join(paths.stateRoot, 'identity-kernel'));
    define('ownerIdentityRoot', () => paths.identityRoot);
  }
  define('tuiIdentityRoot', () => legacy
    ? !(env.APC_IDENTITY_STATE_ROOT || env.EXP239_STATE_ROOT || env.APC_STATE_ROOT)
      && typeof valueOf(settings)?.engine?.stateRoot === 'string'
      ? tools.join(valueOf(settings).engine.stateRoot, 'identity-kernel') : null
    : paths.identityRoot);
  Object.defineProperty(paths, 'tuiIdentityRoot', { ...Object.getOwnPropertyDescriptor(paths, 'tuiIdentityRoot'), enumerable: false });
  const layout = Object.freeze({ kind: legacy ? 'legacy' : 'per-user',
    reason: legacy ? 'package work/ exists' : 'package work/ absent' });
  define('layout', () => layout);
  keepFields(paths);
  if (!legacy) {
    // Validate every source, even when another root masks it. Settings loading
    // can use this object's already-defined settingsFile without recursion.
    const homeValue = valueOf(home);
    if (typeof homeValue !== 'string' || !tools.isAbsolute(homeValue)) {
      usage('home', 'must be an absolute directory');
    }
    const checkDefault = (value, name) => checkedRoot(value, name, tools, packageRoot,
      'installed inside its own data directory');
    checkDefault(tools.dirname(paths.settingsFile), 'settings directory');
    const configuredRoot = valueOf(settings)?.engine?.stateRoot;
    if (configuredRoot != null) checkedRoot(configuredRoot, 'engine.stateRoot', tools, packageRoot);
    if (identityOptions?.stateRoot != null) checkedRoot(identityOptions.stateRoot, 'stateRoot', tools, packageRoot);
    for (const name of ['stateRoot', 'browserCacheDir', 'sessionsRoot', 'brokerRoot', 'identityRoot', 'sessionScopeRoot']) {
      checkDefault(paths[name], name);
    }
  }
  return paths;
}
