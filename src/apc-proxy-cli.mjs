// PROXY26 diagnostics. Only the named target is contacted; no implicit check site.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { readProxySettings } from './apc-settings.mjs';
import { connectProxySocket, loadProxyConfiguration, normalizeProxyConfiguration, proxyBypasses, proxySummary } from './apc-proxy.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const usage = () => { throw Object.assign(new Error('Use apc proxy check [--url URL | --target HOST:PORT].'), { code: 'usage_error', exitCode: 2 }); };

export function configuredProxyStatus(options = {}) {
  const configured = normalizeProxyConfiguration(readProxySettings(options));
  return { proxy: proxySummary(configured), proxyApplies: 'next session start' };
}

export function parseProxyCheckArguments(args) {
  if (args[0] !== 'check' || ![1, 3].includes(args.length)) usage();
  if (args.length === 1) return {};
  const [flag, value] = args.slice(1);
  if (!['--url', '--target'].includes(flag) || typeof value !== 'string' || /[\s\u0000-\u001f\u007f]/u.test(value)) usage();
  let parsed;
  try { parsed = new URL(flag === '--url' ? value : `http://${value}`); } catch { usage(); }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.hash) usage();
  if (flag === '--url') return { url: parsed.href };
  // URL normalizes default ports away, so inspect the authority separately.
  const match = /^(\[[0-9a-f:]+\]|[^:/?#@]+):(\d{1,5})$/iu.exec(value);
  if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535 || parsed.pathname !== '/') usage();
  return { target: { host: match[1].replace(/^\[|\]$/gu, ''), port: Number(match[2]) } };
}

function shownAddresses(html) {
  // Only address candidates from visible text are returned, never page content.
  const text = String(html ?? '').replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/giu, ' ').replace(/<[^>]*>/gu, ' ');
  return [...new Set((text.match(/[0-9a-f:.]+/giu) ?? []).filter(value => isIP(value) !== 0))];
}

// Separate injectable runtime seam: unit checks never launch a real browser.
export async function checkProxyPage(url, config, {
  timeoutMs = 45_000, Runtime, startTunnel, resolveBrowser, readExecutable = readFile, playwright,
} = {}) {
  const target = new URL(url);
  const { startTunnelProxy } = await import('./public-stealth-interaction.mjs');
  const { BrowserKernelPlaywrightRuntime } = await import('./browser-kernel-playwright-runtime.mjs');
  const { createBrowserKernelGuestContainmentObserver } = await import('./browser-kernel-guest-containment.mjs');
  const { surfaceHardwareFor, detectHostProfile } = await import('./browser-kernel-host-profile.mjs');
  const { resolveEngineChromeExecutable } = await import('./browser-kernel-pinned-browser.mjs');
  const browser = (resolveBrowser ?? resolveEngineChromeExecutable)({ root: path.join(engineHome(), 'browser-kernel-b0') });
  if (!browser.executablePath) throw Object.assign(new Error('A browser executable is required for the URL check.'), { code: 'proxy_browser_unavailable' });
  const browserBinarySha256 = sha256(await readExecutable(browser.executablePath));
  const environment = { profileSha256: sha256('apc-proxy-check'), locale: 'en-US',
    timezoneId: Intl.DateTimeFormat().resolvedOptions().timeZone, colorScheme: 'no-preference', reducedMotion: 'no-preference' };
  const observer = createBrowserKernelGuestContainmentObserver({ observeSystem: async input => input.stage === 'postlaunch' ? {
    schema: 'apc-browser-kernel-guest-containment-facts.v1', stage: 'postlaunch', observedAtMs: Date.now(), browserBinarySha256,
    guestUid: 0, guestGid: 0, rootMountReadOnly: true, profileMode: 'tmpfs', profileIdentitySha256: sha256('apc-proxy-check'),
    profileBytes: 0, browserResidentBytes: 0, browserProcessCount: 1, sandboxedProcessCount: 1, seccompBpfProcessCount: 1,
    privateDebugPipe: true, debugEndpointExposed: false, forbiddenArgvPresent: false, thirdPartyStoragePartitioningEnabled: true,
    unsafeSwiftShaderEnabled: false, displayServerPresent: false, contextCount: input.contextCount, pageCount: input.pageCount,
  } : { schema: 'apc-browser-kernel-guest-containment-facts.v1', stage: 'guest_teardown', observedAtMs: Date.now(),
    profileIdentitySha256: sha256('apc-proxy-check'), browserProcessCount: 0, contextCount: input.contextCount,
    pageCount: input.pageCount, profilePathGone: true, privateDebugPipeClosed: true } });
  const tunnel = await (startTunnel ?? startTunnelProxy)({ egressProxy: config });
  tunnel.allow?.(target.hostname);
  let runtime;
  const outcomeForPage = () => {
    const named = tunnel.connectOutcome?.(target.hostname, Number(target.port || (target.protocol === 'https:' ? 443 : 80)));
    return named ?? (target.protocol === 'http:' ? tunnel.connectOutcome?.(target.hostname, 443) : null);
  };
  const priorHeaded = process.env.APC_HEADED_LOGIN;
  process.env.APC_HEADED_LOGIN = '0';
  try {
    runtime = new (Runtime ?? BrowserKernelPlaywrightRuntime)({
      playwright: playwright ?? await import(process.env.APC_DRIVER_IMPL === 'playwright' ? 'playwright-core' : 'patchright'),
      executablePath: browser.executablePath, browserChannel: 'chrome', proxyServer: tunnel.url, environment,
      surfaceProfile: { seed: 'apc-proxy-check', ...surfaceHardwareFor(detectHostProfile()) }, guestContainmentObserver: observer,
      containmentPort: { async verifyPrelaunch() { return true; },
        async verifyPostlaunch() { return { sandboxEnabled: true, displayServerPresent: false, debugEndpointExposed: false,
          guestPostlaunchAttestationSha256: sha256('apc-proxy-check-launch') }; },
        async verifyGuestTeardown() { return { browserProcessTreeGone: true, browserContextGone: true, profileDestroyed: true,
          guestTeardownAttestationSha256: sha256('apc-proxy-check-close') }; } },
      custodyPort: { async withFields() { throw new Error('Proxy checks do not access page credentials.'); } },
      policyPort: { async classifyCurrent(request) { return request.operation === 'navigate' ? true : 'allow_application_read'; } },
      proxyPort: { async beginAtomic() {}, async checkpointAtomic() { return { bytesLeftBoundary: false }; },
        async finishAtomic() { return { bytesLeftBoundary: false }; }, async snapshot() { return {
          pendingRequestCount: 0, credentialDispatches: 0, factorDispatches: 0, applicationMutations: 0 }; } },
    });
    const deadlineAtMs = Date.now() + timeoutMs;
    await runtime.attest({ workerImageSha256: sha256('apc-proxy-check'), browserBinarySha256,
      controllerSha256: sha256('apc-proxy-check'), contractSha256: sha256('apc-proxy-check'), deadlineAtMs });
    await runtime.bindLease();
    await runtime.openContext({ environmentProfileSha256: environment.profileSha256, persistent: false, activePageLimit: 1 });
    const navigation = await runtime.navigate({ url, navigationPermitSha256: sha256(url), waitUntil: 'domcontentloaded', deadlineAtMs });
    if (navigation?.ok === false) throw Object.assign(new Error('The check page could not load.'), { code: 'proxy_page_unavailable' });
    const reached = outcomeForPage();
    if (reached?.last?.kind !== 'connected' || reached.last.viaProxy !== true) {
      throw Object.assign(new Error('The check page has no confirmed proxy connection.'), { code: 'proxy_connection_unconfirmed' });
    }
    const document = await runtime.readSettledDocument({ deadlineAtMs, maximumBytes: 65536 });
    return { loaded: true, exitAddresses: shownAddresses(document.html) };
  } catch (error) {
    const outcome = outcomeForPage();
    const code = [outcome?.last?.code, outcome?.failure?.code].find(value => Object.hasOwn(PROXY_REFUSALS, value));
    if (code) throw Object.assign(new Error(PROXY_REFUSALS[code]), { code });
    throw error;
  } finally {
    try { await runtime?.destroy({ deadlineAtMs: Date.now() + 15_000 }); }
    finally {
      if (priorHeaded === undefined) delete process.env.APC_HEADED_LOGIN; else process.env.APC_HEADED_LOGIN = priorHeaded;
      await tunnel.close();
    }
  }
}

// Refusals the check names as themselves; none of them carries an address or a credential.
const PROXY_REFUSALS = Object.freeze({
  proxy_auth_refused: 'proxy refused the credentials',
  proxy_address_not_public: 'the proxy address is not a public internet address',
  proxy_dns_failed: 'the proxy address could not be resolved',
});

export async function checkProxy({ url, target } = {}, {
  settingsOptions = {}, configuration, pageCheck = checkProxyPage, openSocket = connectProxySocket,
} = {}) {
  const config = configuration === undefined ? await loadProxyConfiguration(readProxySettings(settingsOptions)) : configuration;
  const base = { schema: 'apc-proxy-check.v1', proxy: proxySummary(config) };
  if (!config) return { ...base, ok: false, checked: false, code: 'proxy_not_configured', message: 'No enabled proxy is configured.' };
  if (!url && !target) return { ...base, ok: false, checked: false, code: 'proxy_check_destination_required',
    message: 'Connection and credentials were not checked. Give --target HOST:PORT or --url URL.' };
  try {
    if (url) {
      if (proxyBypasses(config, new URL(url).hostname)) return { ...base, ok: false, checked: false, code: 'proxy_check_bypassed',
        message: 'This URL bypasses the proxy. Use --target HOST:PORT for an explicit proxy connection check.' };
      const result = await pageCheck(url, config);
      return { ...base, ok: true, checked: true, connection: 'accepted', credentials: 'accepted if required', ...result,
        ...(result.exitAddresses?.length ? {} : { message: 'Page loaded; it showed no recognizable exit address.' }) };
    }
    const socket = await openSocket(config, { ...target, forceProxy: true, timeoutMs: 15_000 });
    socket.destroy();
    return { ...base, ok: true, checked: true, connection: 'accepted', credentials: 'accepted if required',
      message: 'The proxy accepted the connection. No exit-address page was requested.' };
  } catch (error) {
    const said = Object.hasOwn(PROXY_REFUSALS, error?.code);
    return { ...base, ok: false, checked: true, code: said ? error.code : 'proxy_check_failed',
      message: said ? PROXY_REFUSALS[error.code] : 'The proxy check could not complete.' };
  }
}

export async function runProxyCli(args, { write = text => process.stdout.write(text), ...options } = {}) {
  const result = await checkProxy(parseProxyCheckArguments(args), options);
  write(`${JSON.stringify(result)}\n`);
  return result.ok ? 0 : 2;
}
