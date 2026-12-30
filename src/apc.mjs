#!/usr/bin/env -S node --disable-warning=ExperimentalWarning

// HOSTEDSWITCH C4: first, before any other module is evaluated: a stray APC_HOSTED leaves this process.
import './apc-hosted-strip.mjs';
import { readFileSync, realpathSync } from 'node:fs';
import { flushCliOutput } from './apc-cli-output.mjs';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { fileURLToPath } from 'node:url';


const manifest = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
);
const { version } = manifest;
const CUSTODY_SCOPE_UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const CUSTODY_MAX_SCOPE_SERIAL = 65_536;

class ApcBrokerCliError extends Error {
  constructor(code, message, exitCode) {
    super(message);
    this.name = 'ApcBrokerCliError';
    this.code = code;
    this.exitCode = exitCode;
  }
}

function failUsage(message) {
  throw new ApcBrokerCliError('usage_error', message, 2);
}

function parseBrokerArguments(argv) {
  const action = argv[0];
  if (!new Set([
    'init', 'status', 'labels', 'custody-status', 'custody-scopes',
  ]).has(action)) {
    failUsage('broker requires init, status, labels, custody-status, or custody-scopes');
  }
  let stateDirectory = null;
  const entryIds = [];
  let afterScope = null;
  let limit = 64;
  let snapshotMaxSerial = null;
  let afterSeen = false;
  let limitSeen = false;
  let snapshotSeen = false;
  let json = false;
  for (let index = 1; index < argv.length; index += 1) {
    const flag = argv[index];
    if (flag === '--json') {
      if (json) failUsage('duplicate argument: --json');
      json = true;
      continue;
    }
    if (!new Set([
      '--state-dir', '--entry', '--after', '--limit', '--snapshot',
    ]).has(flag)) {
      failUsage(`unknown argument: ${flag}`);
    }
    const value = argv[index + 1];
    if (!value || value.startsWith('--')) failUsage(`missing value for ${flag}`);
    if (flag === '--state-dir') {
      if (stateDirectory !== null) failUsage('duplicate argument: --state-dir');
      stateDirectory = path.resolve(value);
    } else if (flag === '--entry') {
      entryIds.push(value);
    } else if (flag === '--after') {
      if (afterSeen) failUsage('duplicate argument: --after');
      if (!CUSTODY_SCOPE_UUID.test(value)) failUsage('invalid value for --after');
      afterSeen = true;
      afterScope = value;
    } else if (flag === '--limit') {
      if (limitSeen) failUsage('duplicate argument: --limit');
      if (!/^[1-9][0-9]*$/u.test(value)) failUsage('invalid value for --limit');
      limitSeen = true;
      limit = Number(value);
      if (!Number.isSafeInteger(limit) || limit > 64) failUsage('invalid value for --limit');
    } else {
      if (snapshotSeen) failUsage('duplicate argument: --snapshot');
      if (!/^(?:0|[1-9][0-9]*)$/u.test(value)) failUsage('invalid value for --snapshot');
      snapshotSeen = true;
      snapshotMaxSerial = Number(value);
      if (!Number.isSafeInteger(snapshotMaxSerial)
        || snapshotMaxSerial > CUSTODY_MAX_SCOPE_SERIAL) {
        failUsage('invalid value for --snapshot');
      }
    }
    index += 1;
  }
  if (action !== 'labels' && entryIds.length > 0) {
    failUsage(`broker ${action} does not accept --entry`);
  }
  if (action !== 'custody-scopes'
    && (afterSeen || limitSeen || snapshotSeen)) {
    failUsage(`broker ${action} does not accept custody inventory arguments`);
  }
  return {
    action,
    stateDirectory,
    entryIds,
    afterScope,
    limit,
    snapshotMaxSerial,
    json,
  };
}

function printBrokerResult(report, json) {
  if (json) {
    process.stdout.write(`${JSON.stringify(report)}\n`);
    return;
  }
  if (report.scope === 'legacy_reference_broker') process.stdout.write(`${report.notice}\n`);
  if (report.operation === 'broker.handshake') {
    process.stdout.write(
      `APC credential broker: ${report.result.store.initialized ? 'initialized' : 'setup-required'}`
      + `; protocol=${report.result.selectedProtocol}`
      + '; private-values=false; provider-traffic=false\n',
    );
    return;
  }
  if (report.operation === 'store.initialize') {
    process.stdout.write(
      `APC credential broker: ${report.result.status}`
      + `; schema=${report.result.store.schemaVersion}`
      + '; private-values=false; provider-traffic=false\n',
    );
    return;
  }
  if (report.operation === 'custody.handshake') {
    process.stdout.write(
      `APC device authority custody: ${report.result.authority.mode}`
      + `; protocol=${report.result.selectedProtocol}`
      + '; production-ready=false; same-uid-isolation=false; real-origin=false\n',
    );
    return;
  }
  if (report.operation === 'scope.inventory') {
    const lines = [
      `APC custody scopes: count=${report.result.entries.length}`
      + `; snapshot=${report.result.snapshotMaxSerial}`
      + `; next=${report.result.nextAfterScope ?? 'complete'}`
      + '; private-values=false; retirement=false',
      ...report.result.entries.map(entry =>
        `${entry.scope} revision=${entry.recordRevision}`
        + ` selector=${entry.currentSelectorSha256}`
        + ` inner-revision=${entry.innerAuthorityRevision}`
        + ` pending-owner=${entry.pendingOwner}`),
    ];
    process.stdout.write(`${lines.join('\n')}\n`);
    return;
  }
  process.stdout.write(
    `APC credential labels: entries=${report.result.entryCount}`
    + `; labels=${report.result.fieldLabelCount}; private-values=false\n`,
  );
}

function parseInternalFactorArguments(argv) {
  const fields = new Map();
  const allowed = new Set([
    '--socket', '--request', '--flow', '--challenge', '--owner-generation',
    '--factor', '--slot', '--expires',
  ]);
  for (let index = 1; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!allowed.has(flag) || !value || value.startsWith('--') || fields.has(flag)) {
      failUsage('invalid internal Browser Kernel factor-delivery argument');
    }
    fields.set(flag, value);
  }
  if (fields.size !== allowed.size || argv.length !== 1 + allowed.size * 2) {
    failUsage('internal Browser Kernel factor delivery requires its exact fixed arguments');
  }
  const expiresAtMs = Number(fields.get('--expires'));
  if (!/^[0-9]+$/u.test(fields.get('--expires')) || !Number.isSafeInteger(expiresAtMs)) {
    failUsage('invalid internal Browser Kernel factor expiry');
  }
  return Object.freeze({
    socketPath: fields.get('--socket'),
    requestId: fields.get('--request'),
    flowId: fields.get('--flow'),
    challengeSha256: fields.get('--challenge'),
    ownerGenerationSha256: fields.get('--owner-generation'),
    factorRef: fields.get('--factor'),
    factorSlotId: fields.get('--slot'),
    expiresAtMs,
  });
}

// SIGNINLANE01419 (a reviewer 14:45Z): setup's result in a few lines; installed without GeoIP, it says network location is
// off and why (setup's own sentence for it).
export function setupSummary(result) {
  // Chrome null: the account lane's own install, which never touches Chrome (VERIFY-2f91dc8af 1).
  const lines = [`Account browser: Camoufox ${result?.camoufox ?? 'missing'}${result?.ubo ? `, uBO ${result.ubo}` : ''}.`
    + (result?.chrome === null ? '' : ` Chrome: ${result?.chrome?.version ?? 'missing'} (${result?.chrome?.source ?? 'none'}).`)];
  const absent = (Array.isArray(result?.messages) ? result.messages : []).find(line => /^GeoIP is not installed/u.test(`${line}`));
  if (absent) lines.push(`Network location is off: ${absent}`);
  // SOLVERINSTALL01431: the solver models' line, only when setup ran that step (never on the account lane's install).
  const solver = result?.solver;
  if (solver) {
    lines.push(solver.state === 'installed' ? 'Solver models: installed.'
      : solver.state === 'present' ? 'Solver models: already installed.'
        : `Solver models: not installed (${solver.code ?? 'solver_install_failed'}). ${solver.message ?? ''} Run apc setup again to retry.`
          .replace(/\s+/gu, ' '));
  }
  // NEMOTRONLANE (round 2, M5): the optional table-reader component's line. Setup NEVER installs it (it is
  // about 9 GB and asks first); the line says where it stands and which command does it.
  const lane = result?.nemotron;
  if (lane) {
    const detail = lane.why && !/^not installed/u.test(lane.why) ? ` (${lane.why})` : '';
    const word = lane.state === 'installed' ? 'installed' : lane.state === 'damaged' ? `damaged${detail}` : 'not installed';
    lines.push(lane.state === 'installed' ? 'Second table reader: installed.'
      : `Second table reader: ${word}. apc models install nemotron states the full size and asks before fetching anything.`);
  }
  return `${lines.join('\n')}\n`;
}

export async function runInternal(argv) {
  if (arguments.length !== 1) failUsage('internal commands accept no injected factories or runners');
  if (argv[0] === 'browser-kernel-installed-host-producer') {
    if (argv.length !== 1) failUsage('internal Browser Kernel installed host producer accepts no arguments');
    const { runBrowserKernelPrivateInstalledHostProducerProcess } = await import('./browser-kernel-private-installed-host-producer-process.mjs');
    return await runBrowserKernelPrivateInstalledHostProducerProcess();
  }
  if (argv[0] === 'browser-kernel-product-owner') {
    if (argv.length !== 1) {
      failUsage('internal Browser Kernel product owner accepts no arguments');
    }
    const { runBrowserKernelPrivateBrokerOwnerProcess } = await import('./browser-kernel-private-broker-owner-process.mjs');
    return await runBrowserKernelPrivateBrokerOwnerProcess();
  }
  // SIGNINLANE01419 D1: the account lane's own one-time install of its browser (src/apc-identity-kernel.mjs starts it in
  // its own process): the same setupApc as `apc setup`, unattended, so pinned versions only.
  if (argv[0] === 'account-browser-install') {
    if (argv.length !== 1) failUsage('internal account-browser-install accepts no arguments');
    const [{ setupApc }, { resolveApcPaths }] = await Promise.all([import('./apc-setup.mjs'), import('./apc-paths.mjs')]);
    const result = await setupApc({ paths: resolveApcPaths(), unattended: true });
    process.stdout.write(setupSummary(result));
    return 0;
  }
  if (argv[0] !== 'browser-kernel-factor-deliver') {
    failUsage('internal requires browser-kernel-installed-host-producer, browser-kernel-product-owner, account-browser-install or browser-kernel-factor-deliver');
  }
  const input = parseInternalFactorArguments(argv);
  const { runBrowserKernelPrivateBrokerFactorProcess } = await import('./browser-kernel-private-broker-factor-process.mjs');
  const result = await runBrowserKernelPrivateBrokerFactorProcess(input);
  process.stdout.write(`${JSON.stringify(result)}\n`);
  return 0;
}

// `apc broker --help`: the jobs an agent or a person does with the broker and
// the command for each — the table `help broker` opens with, shipped in src
// (apc-broker-jobs.mjs) — then the shell commands.
function brokerJobsHelp(table) {
  return `APC broker — what to do, and how

${table}

Shell:
  apc broker                    open the Broker app (a person: add a field, paste a value hidden)
  apc broker find WORDS [--session LABEL] [--limit N] [--after NEXT] [--json]
                                entries by title, site, folder or field name (the session's vault, unlocked), 25 at a
                                time; --after takes the next an answer gave
  apc broker import plan PATH [--site ORIGIN] [--user NAME] [--json]
  apc broker import write PATH --plan-id PLAN [--site ORIGIN] [--user NAME] [--json]
                                reads an ordinary export file inside APC; the person approves the exact plan in Relay (gate off: nobody is asked)
  apc relay [session-label]     open the Relay tab for pending private transfers
  apc broker bind --vault /abs/path.kdbx [--keyfile /abs/path.key] [--write]
  apc broker enroll             store a key derived from the vault master so agents open the vault
                                without you: the login keychain (macOS); on Linux one file in APC's
                                own key folder (0600 in a 0700 folder). Typed once, hidden; not Windows
  apc broker unenroll           remove that stored key (Linux: also any copy 0.10.14.4-.5 kept in the
                                Secret Service; by hand: secret-tool clear service apc-vault-key
                                account /abs/path.kdbx)
  apc help broker               the full broker reference

The key file on Linux is plaintext at rest: only your account and your disk encryption (LUKS,
for example) protect it. root or another admin can read it, backups and snapshots of your home
folder carry it, and it opens every vault with the same master, the broker's vault backups included.
It is a fast hash of the master, so whoever copies it can test guesses at the master quickly. After
changing the master, enroll again; the old key still opens backups made before the change.
`;
}

// `apc broker find WORDS`: the session's broker op, through the front door.
// FRICTION01431 (item 8, the owner's report of 4 Dec): the owner's agent ran `apc broker find --json --limit 200
// 2>/dev/null` and read nothing: the refusal went to stderr only. Under --json every refusal of this command is one JSON
// line on stdout with a next; a --limit over 25 answers the first 25 with a note naming the next page's command
// (--after takes the `next` an answer gave, as the op's `after` does).
const BROKER_FIND_PAGE_MAX = 25;
const shellWord = word => (/^[A-Za-z0-9_@%+=:,./-]+$/u.test(word) ? word : `'${word.replaceAll("'", "'\\''")}'`);
export function brokerFindCommandLine({ words = [], session = null, json = false, limit = null, after = null } = {}) {
  return ['apc', 'broker', 'find', ...words, ...(session !== null ? ['--session', session] : []), ...(json ? ['--json'] : []),
    ...(limit !== null ? ['--limit', String(limit)] : []), ...(after !== null ? ['--after', String(after)] : [])]
    .map(shellWord).join(' ');
}
// The arguments, read whole before any is judged, so a refusal's next can repeat the rest of the command as it was.
export function parseBrokerFindArguments(argv) {
  const found = { json: false, words: [], session: null, sessionMissing: false, limit: null, after: null, unknown: [] };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const value = typeof argv[index + 1] === 'string' && !argv[index + 1].startsWith('--') ? argv[index + 1] : null;
    if (arg === '--json') found.json = true;
    else if (arg === '--session') { if (value === null) found.sessionMissing = true; else { found.session = value; index += 1; } }
    else if (arg === '--limit') { found.limit = value ?? ''; if (value !== null) index += 1; }
    else if (arg === '--after') { found.after = value ?? ''; if (value !== null) index += 1; }
    else if (arg.startsWith('--')) found.unknown.push(arg);
    else found.words.push(arg);
  }
  const limit = found.limit === null ? null : /^\d{1,9}$/u.test(found.limit) && Number(found.limit) >= 1 ? Number(found.limit) : NaN;
  const page = { words: found.words, session: found.session, json: found.json,
    limit: Number.isNaN(limit) || limit === null ? null : Math.min(limit, BROKER_FIND_PAGE_MAX),
    after: found.after !== null && /^\d{1,6}$/u.test(found.after) ? found.after : null };
  const refusal = (error, next) => ({ ...page, refusal: { ok: false, code: 'usage_error', error, next } });
  if (found.sessionMissing) return refusal('Pass a label after --session.', brokerFindCommandLine({ ...page, session: 'LABEL' }));
  if (found.unknown.length) {
    return refusal(`unknown argument: ${found.unknown[0]}; apc broker find takes WORDS, --session LABEL, --limit 1 to 25, --after NEXT and --json`,
      brokerFindCommandLine(page));
  }
  if (Number.isNaN(limit) || found.limit === '') {
    return refusal(`--limit takes a whole number from 1 to ${BROKER_FIND_PAGE_MAX}`, brokerFindCommandLine({ ...page, limit: BROKER_FIND_PAGE_MAX }));
  }
  if (found.after !== null && page.after === null) {
    return refusal('--after takes the `next` a previous answer gave', brokerFindCommandLine({ ...page, after: null }));
  }
  return { ...page, over: limit !== null && limit > BROKER_FIND_PAGE_MAX ? limit : null };
}
// The note an answer to a --limit over the cap carries: what it holds, and the next page's command while more remain.
export function brokerFindOverCapNote(page, answer) {
  const listed = Array.isArray(answer?.entries) ? `${answer.entries.length}` : `the first ${BROKER_FIND_PAGE_MAX} at most`;
  const head = `--limit takes at most ${BROKER_FIND_PAGE_MAX} (${page.over} asked): this answer lists ${listed}`
    + `${Number.isSafeInteger(answer?.total) ? ` of ${answer.total}` : ''}`;
  return typeof answer?.next === 'string'
    ? `${head}; the next page: ${brokerFindCommandLine({ ...page, limit: BROKER_FIND_PAGE_MAX, after: answer.next })}`
    : `${head}; there is no next page`;
}
async function runBrokerImport(argv) {
  const action = argv[0];
  if (!['plan', 'write'].includes(action)) failUsage('apc broker import plan PATH or apc broker import write PATH --plan-id PLAN');
  if (typeof argv[1] !== 'string' || argv[1].startsWith('--')) failUsage('password import takes PATH');
  let planId = null, json = false, session = null, sites = [], users = [], mapping = null;
  for (let index = 2; index < argv.length; index += 1) {
    const flag = argv[index], value = argv[index + 1];
    if (flag === '--json') { if (json) failUsage('duplicate argument: --json'); json = true; continue; }
    if (!['--plan-id', '--site', '--user', '--session', '--mapping'].includes(flag) || !value || value.startsWith('--')) failUsage(`unknown or missing argument: ${flag}`);
    if (flag === '--plan-id') { if (planId !== null || !/^[a-f0-9]{64}$/u.test(value)) failUsage('--plan-id takes the 64-hex plan id from import plan'); planId = value; }
    else if (flag === '--site') sites.push(value);
    else if (flag === '--user') users.push(value);
    else if (flag === '--session') { if (session !== null) failUsage('duplicate argument: --session'); session = value; }
    else { if (mapping !== null) failUsage('duplicate argument: --mapping'); try { mapping = JSON.parse(value); } catch { failUsage('--mapping takes JSON column roles'); } }
    index += 1;
  }
  if (action === 'write' && planId === null) failUsage('import write takes --plan-id PLAN');
  if (action === 'plan' && planId !== null) failUsage('import plan does not take --plan-id');
  const select = sites.length || users.length ? { ...(sites.length ? { sites } : {}), ...(users.length ? { users } : {}) } : undefined;
  const command = { op: action === 'plan' ? 'brokerImportPlan' : 'brokerImportWrite', path: path.resolve(argv[1]),
    ...(planId === null ? {} : { planId }), ...(select ? { select } : {}), ...(mapping === null ? {} : { mapping }) };
  const front = [...(json ? ['--json'] : []), ...(session === null ? [] : ['--session', session])];
  const { runBrowserCli } = await import('./apc-browser-cli.mjs');
  return await runBrowserCli([...front, JSON.stringify(command)]);
}

async function runBrokerFind(argv) {
  const page = parseBrokerFindArguments(argv);
  if (page.refusal) {
    if (page.json) {
      process.stdout.write(`${JSON.stringify(page.refusal)}\n`);
      return 2;
    }
    throw new ApcBrokerCliError('usage_error', `${page.refusal.error} (next: ${page.refusal.next})`, 2);
  }
  const front = [...(page.json ? ['--json'] : []), ...(page.session !== null ? ['--session', page.session] : [])];
  const command = JSON.stringify({ op: 'brokerFind', ...(page.words.length ? { words: page.words.join(' ') } : {}),
    ...(page.limit !== null ? { limit: page.limit } : {}), ...(page.after !== null ? { after: page.after } : {}) });
  if (page.over !== null && page.json) return await runBrokerFindOverCap(page);
  if (page.over !== null) {
    process.stderr.write(`--limit takes at most ${BROKER_FIND_PAGE_MAX} (${page.over} asked): this answer lists the first ${BROKER_FIND_PAGE_MAX} at most; `
      + `page on with ${brokerFindCommandLine({ ...page, limit: BROKER_FIND_PAGE_MAX, after: 'NEXT' })}, NEXT being the answer's next\n`);
  }
  const { runBrowserCli } = await import('./apc-browser-cli.mjs');
  try {
    return await runBrowserCli([...front, command]);
  } catch (error) {
    // A session that could not answer (busy, unavailable, failed to start): under --json its refusal is on stdout too.
    if (page.json && typeof error?.code === 'string' && Number.isInteger(error?.exitCode)) {
      process.stdout.write(`${JSON.stringify({ ok: false, code: error.code, error: error.message ?? 'APC command failed safely',
        next: `apc status${page.session !== null ? ` --session ${shellWord(page.session)}` : ''} --json` })}\n`);
    }
    throw error;
  }
}
// Under --json the answer is one JSON object: the same command with --limit 25 runs as a child of this one, and its one
// answer comes back with the note in it (the session door writes its answer straight to stdout, so it is read here).
async function brokerFindChild(argv) {
  const { spawn } = await import('node:child_process');
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...process.execArgv, fileURLToPath(import.meta.url), ...argv], { stdio: ['ignore', 'pipe', 'inherit'] });
    const chunks = [];
    child.stdout.on('data', chunk => chunks.push(chunk));
    child.once('error', reject);
    child.once('close', exitCode => resolve({ code: exitCode ?? 1, stdout: Buffer.concat(chunks).toString('utf8') }));
  });
}
export async function runBrokerFindOverCap(page, { child = brokerFindChild, write = text => process.stdout.write(text) } = {}) {
  const { code, stdout } = await child(['broker', 'find', ...page.words, ...(page.session !== null ? ['--session', page.session] : []),
    '--json', '--limit', String(BROKER_FIND_PAGE_MAX), ...(page.after !== null ? ['--after', page.after] : [])]);
  let answer = null;
  try { answer = JSON.parse(stdout); } catch { answer = null; }
  if (answer === null || typeof answer !== 'object' || Array.isArray(answer) || answer.ok === false) { write(stdout); return code; }
  write(`${JSON.stringify({ ...answer, note: brokerFindOverCapNote(page, answer) })}\n`);
  return code;
}

// `apc challenge show|hide|status [--session LABEL] [--json]`: the local
// handoff of a session whose settings say engine.handoff "local" (D-526).
// LIVEVIEW1112 (Advisor rulings 190, 191 and 197): `apc view [stop|status] [LABEL | --session LABEL] [--json]`.
// The person opens the live view of a running session in a window of its own; typing the word is the yes. It goes to
// the session's view door (src/apc-view-endpoint.mjs), never through an agent operation, and it prints no token and no
// address: nothing here is of use to an agent.
// LIVEVIEW1112 fix 4 (A13): the same three words for an account session. NAME is resolved against the running kernel's
// own list, once; the request names that identity and that kernel, so it can reach no other account. No token and no
// address is printed.
async function runAccountView(word, name, json) {
  const { readIdentityKernelStatus, identityKernelPaths } = await import('./apc-identity-kernel.mjs');
  const { viewRequest, viewSocketPathOf } = await import('./apc-view-endpoint.mjs');
  const say = (reply, line) => { process.stdout.write(`${json ? JSON.stringify(reply) : line}\n`); return reply.ok === true ? 0 : 5; };
  const status = await readIdentityKernelStatus({ timeoutMs: 1500 }).catch(() => null);
  if (!status || status.online !== true || !Number.isSafeInteger(status.kernelPid)) return say({ ok: false, code: 'view_unreachable', error: 'The account browser is not running.' }, 'The account browser is not running.');
  const rows = (status.identities ?? []).filter(row => row.accountId);
  const found = rows.filter(row => row.id === name).length === 1 ? rows.filter(row => row.id === name) : rows.filter(row => row.label === name);
  if (found.length !== 1) {
    const error = found.length === 0 ? `No account is named ${JSON.stringify(name)}.` : `More than one account is labelled ${JSON.stringify(name)}; use its id.`;
    return say({ ok: false, code: 'view_not_found', error }, error);
  }
  const reply = await viewRequest(viewSocketPathOf(identityKernelPaths({}).socketPath),
    { ...(word === 'start' ? { view: 'start', personSaidYes: true } : word === 'stop' ? { view: 'stop' } : { view: 'state' }), identityId: found[0].id, kernelPid: status.kernelPid }, { accounts: true });
  const shown = Object.fromEntries(['ok', 'code', 'error', 'viewId', 'state', 'view', 'since', 'origin', 'how', 'reason', 'stopped', 'releasing'].filter(key => reply?.[key] !== undefined).map(key => [key, reply[key]]));
  const release = reply?.release ?? reply?.lastRelease;
  if (release && typeof release.sessionSaved === 'boolean') shown.sessionSaved = release.sessionSaved;
  const unsaved = shown.sessionSaved === false ? ' The account\'s session could not be saved when control ended.' : '';
  return say(shown, shown.ok !== true ? (shown.error ?? `The view could not be ${word === 'stop' ? 'stopped' : word === 'status' ? 'read' : 'opened'} (${shown.code ?? 'no reply'}).`)
    : word === 'start' ? 'The live view of this account is open in its own window. Close the window, or run apc view stop --account NAME, to end it.'
      : word === 'stop' ? `The live view is closed.${unsaved}`
        : shown.view === 'none' ? `No live view is open for this account.${unsaved}` : `Live view: ${shown.view === 'control' ? 'a person is in control' : shown.view}${shown.origin ? ` of ${shown.origin}` : ''}.${unsaved}`);
}

async function runView(argv) {
  let word = 'start', label = null, json = false, account = null;
  for (let index = 0; index < argv.length; index += 1) {
    const item = argv[index];
    if (item === '--json') { json = true; continue; }
    if (item === '--session' && typeof argv[index + 1] === 'string' && !argv[index + 1].startsWith('--') && label === null) { label = argv[index += 1]; continue; }
    // Fix 4: `--account NAME` is an account's page in the account browser (its id, or its label where one account has it).
    if (item === '--account' && typeof argv[index + 1] === 'string' && !argv[index + 1].startsWith('--') && account === null) { account = argv[index += 1]; continue; }
    if (index === 0 && ['stop', 'status'].includes(item)) { word = item; continue; }
    if (!item.startsWith('--') && label === null) { label = item; continue; }
    failUsage('apc view [stop|status] [LABEL | --session LABEL | --account NAME] [--json]');
  }
  if (account !== null && label !== null) failUsage('apc view [stop|status] [LABEL | --session LABEL | --account NAME] [--json]');
  if (account !== null) return runAccountView(word, account, json);
  const { browserCliPaths } = await import('./apc-browser-session-status.mjs');
  const { viewRequest, viewSocketPathOf } = await import('./apc-view-endpoint.mjs');
  const paths = browserCliPaths({ label: label ?? process.env.APC_SESSION_LABEL ?? 'default' });
  const reply = await viewRequest(viewSocketPathOf(paths.socketPath),
    word === 'start' ? { view: 'start', personSaidYes: true } : word === 'stop' ? { view: 'stop' } : { view: 'state' });
  // (A window start returns no address; whatever a reply holds, only these fields are ever printed.)
  const shown = Object.fromEntries(['ok', 'code', 'error', 'viewId', 'state', 'view', 'since', 'origin', 'how', 'reason', 'stopped'].filter(key => reply?.[key] !== undefined).map(key => [key, reply[key]]));
  const line = json ? JSON.stringify(shown)
    : shown.ok !== true ? (shown.error ?? `The view could not be ${word === 'stop' ? 'stopped' : word === 'status' ? 'read' : 'opened'} (${shown.code ?? 'no reply'}).`)
      : word === 'start' ? 'The live view of this session is open in its own window. Close the window, or run apc view stop, to end it.'
        : word === 'stop' ? 'The live view is closed.'
          : shown.view === 'none' ? 'No live view is open for this session.' : `Live view: ${shown.view === 'control' ? 'a person is in control' : shown.view}${shown.origin ? ` of ${shown.origin}` : ''}.`;
  process.stdout.write(`${line}\n`);
  return shown.ok === true ? 0 : 5;
}

async function runChallenge(argv) {
  const action = argv[0];
  if (!['show', 'hide', 'status', 'answer', 'skip'].includes(action)) failUsage('apc challenge show|hide|status|answer|skip [--ref REF] [--window|--picture] [--person-said-yes] [--restart] [--session LABEL] [--json]');
  const front = [], words = [], command = { op: 'handoff', action };
  for (let index = 1; index < argv.length; index += 1) {
    if (argv[index] === '--json') { front.push('--json'); continue; }
    if (argv[index] === '--session' && typeof argv[index + 1] === 'string' && !argv[index + 1].startsWith('--')) {
      front.push('--session', argv[index += 1]); continue;
    }
    if (action === 'show' && argv[index] === '--person-said-yes') { command.personSaidYes = true; continue; }
    // FRICTION01431: the shell form of the next a window-less session gives, {"op":"handoff","mode":"local","action":"show","restart":true}.
    if (action === 'show' && argv[index] === '--restart') { command.restart = true; continue; }
    if (['show', 'answer'].includes(action) && argv[index] === '--ref') {
      if (command.ref !== undefined || !argv[index + 1] || argv[index + 1].startsWith('--')) failUsage('--ref takes one verification check ref');
      command.ref = argv[++index]; command.mode = 'challenge'; continue;
    }
    if (action === 'show' && ['--window', '--picture'].includes(argv[index])) { command[argv[index].slice(2)] = true; command.mode = 'challenge'; continue; }
    if (action === 'answer' && !argv[index].startsWith('--')) { words.push(argv[index]); continue; }
    failUsage(`unknown argument: ${argv[index]}`);
  }
  if (command.window && command.picture) failUsage('choose --window or --picture');
  if (command.restart === true) {
    if (command.mode === 'challenge') failUsage('--restart opens the session\'s own window; it does not go with --ref, --window or --picture');
    command.mode = 'local';
  }
  if (action === 'answer') { if (!words.length) failUsage('challenge answer needs the person\'s words'); command.text = words.join(' '); command.mode = 'challenge'; }
  if (action === 'skip') command.mode = 'challenge';
  const { runBrowserCli } = await import('./apc-browser-cli.mjs');
  return runBrowserCli([...front, JSON.stringify(command)]);
}

async function runBroker(argv) {
  if (['--help', '-h', 'help'].includes(argv[0]) && argv.length === 1) {
    const { BROKER_JOBS_TABLE } = await import('./apc-broker-jobs.mjs');
    process.stdout.write(brokerJobsHelp(BROKER_JOBS_TABLE));
    return 0;
  }
  if (argv[0] === 'find') return await runBrokerFind(argv.slice(1));
  if (argv[0] === 'import') return await runBrokerImport(argv.slice(1));
  // Vault surface (2026-09-21): bare `apc broker` opens the broker vault
  // view — the full-screen TUI per the commissioned design; until it
  // lands, a headless summary. `apc broker vault ...` is the headless
  // family. These coexist with the custody-status/scopes actions below.
  if (argv.length === 0) {
    if (process.stdout.isTTY) {
      const { runBrokerTui } = await import('./apc-broker-tui.mjs');
      await runBrokerTui({});
      return 0;
    }
    return await runBrokerVault(['summary']);
  }
  if (argv[0] === 'sessions') {
    const { persistedSessions } = await import('./apc-broker-sessions.mjs');
    const result = persistedSessions();
    const asJson = argv.includes('--json');
    if (asJson) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      return 0;
    }
    process.stdout.write('authenticated sessions the engine retains:\n');
    if (result.sessions.length === 0) {
      process.stdout.write('  (none — no durable session cookies in the jar)\n');
      return 0;
    }
    for (const s of result.sessions) {
      process.stdout.write(`  ✓ ${s.origin.padEnd(32)} ${s.persistent ? 'persistent' : 'session  '} ${s.sessionCookies.slice(0, 3).join(', ')}\n`);
    }
    return 0;
  }
  if (argv[0] === 'confirm') {
    const { loadBrokerSettings, saveBrokerSettings } = await import('./apc-broker-confirm.mjs');
    const mode = argv[1];
    if (mode === 'on' || mode === 'off') {
      saveBrokerSettings({ transferConfirmation: mode });
    }
    const current = loadBrokerSettings();
    process.stdout.write(`transfer confirmation: ${current.transferConfirmation}`
      + `${mode === 'on' || mode === 'off' ? ` (set to ${mode})` : ''}\n`);
    return 0;
  }
  // SIGNINR2 F1 (6 Dec 2026): forget the logins the broker learned on one site (apc broker forget-site HOST [--login ID]
  // [--vault PATH]). It only takes suggestions away; the vault and its saved sites are never touched.
  if (argv[0] === 'forget-site') {
    const host = argv[1];
    if (typeof host !== 'string' || !host || host.startsWith('--')) failUsage('apc broker forget-site HOST [--login ID] [--vault PATH]');
    const flag = name => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : null);
    const { loadBinding } = await import('./apc-broker-binding.mjs');
    const { forgetSignInLinks } = await import('./apc-signin-links.mjs');
    const os = await import('node:os');
    const vaultPath = flag('--vault') ?? process.env.APC_BROKER_VAULT ?? loadBinding().vaultPath
      ?? resolveLegacyApcPaths({ home: os.homedir }).enrollmentVaultPath;
    const result = forgetSignInLinks(vaultPath, host, { entryId: flag('--login') });
    if (result.host === null) failUsage('forget-site takes a site such as example.com or https://example.com:8443');
    process.stdout.write(argv.includes('--json') ? `${JSON.stringify({ ok: true, ...result })}\n`
      : `${result.forgotten ? `forgot ${result.forgotten} learned login link${result.forgotten === 1 ? '' : 's'}` : 'nothing learned'} for ${result.host}\n`);
    return 0;
  }
  if (argv[0] === 'enroll') {
    const { enrollVaultPassphrase } = await import('./apc-broker-confirm.mjs');
    const { loadBinding } = await import('./apc-broker-binding.mjs');
    const vaultFlag = argv.includes('--vault') ? argv[argv.indexOf('--vault') + 1] : null;
    const os = await import('node:os');
    const pathMod = await import('node:path');
    const vaultPath = vaultFlag ?? loadBinding().vaultPath
      ?? resolveLegacyApcPaths({ home: os.homedir }).enrollmentVaultPath;
    let result;
    // A refusal keeps its own code (cancelled, invalid, unavailable), not internal_error.
    try { result = enrollVaultPassphrase({ vaultPath }); } catch (error) {
      if (error?.name === 'ApCBrokerConfirmError') throw new ApcBrokerCliError(error.code, error.message, 11);
      throw error;
    }
    process.stdout.write(`enrolled: ${result.vaultPath} (${result.store === 'apc-key-file' ? 'APC\'s own key file' : 'login keychain'}; only a key derived from the master is stored)\n`
      + (result.store === 'apc-key-file' ? 'note: the key file is plaintext at rest, protected only by your account and disk encryption; root, '
        + 'backups of your home folder and any vault with the same master are within its reach (apc broker --help)\n' : '')
      + (result.boundVault === false ? 'note: this vault is not the bound one; agents use the key only while it is (apc broker bind --vault ...)\n' : '')
      + (result.legacyMasterStored ? 'note: the master an older enrollment stored could not be removed yet; the next unlock retries\n' : ''));
    return 0;
  }
  if (argv[0] === 'unenroll') {
    const { unenrollVaultPassphrase } = await import('./apc-broker-confirm.mjs');
    const { loadBinding } = await import('./apc-broker-binding.mjs');
    const vaultFlag = argv.includes('--vault') ? argv[argv.indexOf('--vault') + 1] : null;
    const os = await import('node:os');
    const vaultPath = vaultFlag ?? loadBinding().vaultPath
      ?? resolveLegacyApcPaths({ home: os.homedir }).enrollmentVaultPath;
    let result;
    try { result = unenrollVaultPassphrase({ vaultPath }); } catch (error) {
      if (error?.name === 'ApCBrokerConfirmError') throw new ApcBrokerCliError(error.code, error.message, 11);
      throw error;
    }
    process.stdout.write(result.removed ? `unenrolled: ${result.vaultPath}\n` : `nothing removed for ${result.vaultPath} (not enrolled, or the keychain/keyring is locked)\n`);
    // One-time migration: the Secret Service item 0.10.14.4-0.10.14.5 stored on Linux.
    if (result.secretServiceItem === 'removed') process.stdout.write('also removed: the copy an earlier build kept in the Secret Service login keyring\n');
    if (result.secretServiceItem === 'kept') process.stdout.write('note: an earlier build\'s copy in the Secret Service login keyring is still there; '
      + `remove it with: secret-tool clear service apc-vault-key account ${result.vaultPath}\n`);
    return 0;
  }
  if (argv[0] === 'bind') {
    // Persist the vault binding (paths only — never contents): the TUI
    // and headless surface load it as their default vault + keyfile.
    const vaultFlag = argv.includes('--vault') ? argv[argv.indexOf('--vault') + 1] : null;
    const keyFlag = argv.includes('--keyfile') ? argv[argv.indexOf('--keyfile') + 1] : null;
    if (!vaultFlag || !vaultFlag.startsWith('/')) {
      process.stderr.write('apc broker bind --vault /abs/path.kdbx [--keyfile /abs/path.key]\n');
      return 2;
    }
    // H6: neither the vault nor its key file may live in APC's vault-key folder.
    const { insideVaultKeyStore } = await import('./apc-protected-paths.mjs');
    if (insideVaultKeyStore(vaultFlag) || (keyFlag !== null && insideVaultKeyStore(keyFlag))) {
      throw new ApcBrokerCliError('broker_input_invalid', 'that vault or key file path cannot be bound', 11);
    }
    const { saveBinding, loadBinding } = await import('./apc-broker-tui.mjs');
    const writable = argv.includes('--write');
    const prior = loadBinding();
    saveBinding({
      vaultPath: vaultFlag,
      keyFile: keyFlag ?? prior.keyFile,
      writable: argv.includes('--read-only') ? false : writable || (prior.writable && vaultFlag === prior.vaultPath),
    });
    const binding = loadBinding();
    process.stdout.write(`bound vault: ${vaultFlag}${keyFlag ? `\nkeyfile:    ${keyFlag}` : '\nkeyfile:    (unchanged)'}\nposture:    ${binding.writable ? 'read-write (merge protocol)' : 'read-only'}\n`);
    return 0;
  }
  if (argv[0] === 'vault' && argv.length === 1) {
    return await runBrokerVault(['summary']);
  }
  if (argv[0] === 'vault') {
    return await runBrokerVault(argv.slice(1));
  }
  const parsed = parseBrokerArguments(argv);
  if (parsed.stateDirectory) {
    // H1: the reference broker's --state-dir never reads or writes the KDBX broker's own files.
    const { PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE, pathRefused } = await import('./apc-protected-paths.mjs');
    if (pathRefused(parsed.stateDirectory)) throw new ApcBrokerCliError(PATH_REFUSED_CODE, PATH_REFUSED_MESSAGE, 2);
  }
  if (parsed.action === 'custody-status' || parsed.action === 'custody-scopes') {
    const [{
      defaultDeviceAuthorityCustodyStateDirectory,
      requestProviderOffDeviceAuthorityCustody,
      DeviceAuthorityCustodyClientError,
    }, {
      DeviceAuthorityCustodyProtocolError,
    }] = await Promise.all([
      import('./device-authority-custody-client.mjs'),
      import('./device-authority-custody-protocol.mjs'),
    ]);
    const stateDirectory = parsed.stateDirectory
      ?? defaultDeviceAuthorityCustodyStateDirectory();
    try {
      const result = await requestProviderOffDeviceAuthorityCustody({
        operation: parsed.action === 'custody-status' ? 'handshake' : 'scope.inventory',
        payload: parsed.action === 'custody-status' ? {} : {
          afterScope: parsed.afterScope,
          limit: parsed.limit,
          snapshotMaxSerial: parsed.snapshotMaxSerial,
        },
        stateDirectory,
      });
      const report = {
        operation: parsed.action === 'custody-status'
          ? 'custody.handshake' : 'scope.inventory',
        result,
      };
      printBrokerResult(report, parsed.json);
      return 0;
    } catch (error) {
      if (error instanceof DeviceAuthorityCustodyClientError
        || error instanceof DeviceAuthorityCustodyProtocolError) {
        throw new ApcBrokerCliError(error.code, error.message, 11);
      }
      throw error;
    }
  }
  const [{
    CredentialBrokerClientError,
    defaultCredentialBrokerStateDirectory,
    requestReferenceCredentialBroker,
  }, {
    APC_CREDENTIAL_BROKER_PROTOCOL,
    CredentialBrokerProtocolError,
  }] = await Promise.all([
    import('./credential-broker-client.mjs'),
    import('./credential-broker-protocol.mjs'),
  ]);
  const stateDirectory = parsed.stateDirectory ?? defaultCredentialBrokerStateDirectory();
  const operation = parsed.action === 'init'
    ? 'store.initialize'
    : parsed.action === 'status' ? 'broker.handshake' : 'metadata.labels.list';
  const payload = parsed.action === 'init'
    ? { confirmEmptyStore: true }
    : parsed.action === 'status'
      ? { supportedProtocols: [APC_CREDENTIAL_BROKER_PROTOCOL] }
      : {
          scope: {
            mode: 'provider-off-metadata-only',
            ...(parsed.entryIds.length > 0 ? { entryIds: parsed.entryIds } : {}),
          },
        };
  let report;
  try {
    report = await requestReferenceCredentialBroker({
      operation,
      payload,
      clientVersion: version,
      stateDirectory,
    });
  } catch (error) {
    if (error instanceof CredentialBrokerClientError
      || error instanceof CredentialBrokerProtocolError) {
      throw new ApcBrokerCliError(error.code, error.message, 11);
    }
    throw error;
  }
  printBrokerResult(parsed.action === 'status' ? { ...report,
    scope: 'legacy_reference_broker', nextCommand: 'apc status --json',
    notice: 'Reference protocol only. These provider-off flags do not describe the current vault, saved accounts or browser. Use apc status --json.',
  } : report, parsed.json);
  return 0;
}

function brokerHelp(baseHelp) {
  return baseHelp
    .replace(
      'Usage:\n',
      'Usage:\n  apc desktop [--help]  Open the installed desktop app\n'
      + '  apc viewer            Open the local web interface at the printed URL\n'
      + '  apc                   Open Broker and Engine\n'
      + '  apc [--session LABEL] \'<json>\' | -  Run JSON arguments or commands on stdin in a browser session\n'
      + '  apc proxy check [--url URL | --target HOST:PORT]   Check browser egress proxy\n'
      + '  apc hello [--json]   Browser session capabilities and configured proxy\n'
      + '  apc clear-profile-lock --session LABEL  Operator recovery after a lock host is gone for good\n'
      + '  apc status [--json]   Current browser, vault, accounts and review readiness\n'
      + '  apc help [topic]     Current browser/account/broker reference\n'
      + '  apc site --help        Mapped sites and learned tasks: do a site\'s work without a browser\n'
      + '  apc settings           List the agent/person settings catalogue\n  apc accounts           Open Broker > OAuth\n'
      + '  apc drive [--url URL] -- TASK  Fast mode: a TypeSafe chooser runs the routine steps (Engine settings)\n'
      + '  apc mcp               Protocolis as an MCP server over stdio (apc mcp --help)\n'
      + '  apc relay [session-label]  Open the Relay tab for pending private transfers\n'
      + '  apc broker --help      What to do with the broker, and the command for each job\n'
      + '  apc challenge show|answer|hide|status|skip [--session LABEL]  Person verification; show --window or --picture, choose a listed check with --ref REF\n'
      + '  apc view [stop|status] [LABEL]         Watch a running session live in its own window; take control and give it back there\n'
      + '  apc view [stop|status] --account NAME  The same for an account session (a provider sign-in in the account browser)\n'
      + '  apc broker find WORDS [--session LABEL] [--limit N] [--json]  Vault entries by their words; no values, except a saved address, email or phone number, and a person\'s home and work address, that the person left readable\n'
      + '  apc broker init|status|labels [--state-dir DIR] [--entry ID] [--json]\n'
      + '  apc broker custody-status [--state-dir DIR] [--json]\n'
      + '  apc broker custody-scopes [--state-dir DIR] [--after UUID]'
      + ' [--limit 1..64] [--snapshot N] [--json]\n',
    )
    .replace(
      'Commands:\n',
      'Commands:\n  broker     Open the real vault; legacy status/init/labels inspect the reference broker.\n'
      + '             Reference status/init/labels accept no private values or provider traffic.\n'
      + '             Custody commands expose only provider-off status and scope digests.\n',
    );
}

function parseDevLaneArguments(argv) {
  let targetUrl = null;
  let credentialOrigin = null;
  let intent = null;
  let factorFile = null;
  let checkDescriptor = false;
  const allowedOrigins = [];
  for (let index = 0; index < argv.length; index += 1) {
    const flag = argv[index];
    if (flag === '--check-descriptor') {
      if (argv.length !== 1) failUsage('--check-descriptor accepts no other arguments');
      checkDescriptor = true;
      break;
    }
    const value = argv[index + 1];
    if (!new Set(['--url', '--credential-origin', '--allowed-origin', '--intent', '--factor-file']).has(flag)
      || !value || value.startsWith('--')) {
      failUsage(`invalid dev-lane argument: ${flag ?? '(none)'}`);
    }
    if (flag === '--url') {
      if (targetUrl !== null) failUsage('duplicate argument: --url');
      targetUrl = value;
    } else if (flag === '--credential-origin') {
      if (credentialOrigin !== null) failUsage('duplicate argument: --credential-origin');
      credentialOrigin = value;
    } else if (flag === '--allowed-origin') {
      allowedOrigins.push(value);
    } else if (flag === '--intent') {
      if (intent !== null) failUsage('duplicate argument: --intent');
      intent = value;
    } else {
      if (factorFile !== null) failUsage('duplicate argument: --factor-file');
      factorFile = path.resolve(value);
    }
    index += 1;
  }
  return Object.freeze({
    targetUrl, credentialOrigin, allowedOrigins, intent, factorFile, checkDescriptor,
  });
}

async function runDevLane(argv) {
  // Explicit macOS development route for the EXP235 Browser Kernel dev lane.
  // It runs only under the KeeVault broker descriptor (UWC_CREDENTIAL_REF/FD);
  // credentials never enter argv, environment, files, or output.
  const parsed = parseDevLaneArguments(argv);
  const { validateBrokerCredentialDescriptor } = await import('./credential-packet.mjs');
  const reference = process.env.UWC_CREDENTIAL_REF;
  if (typeof reference !== 'string' || reference.length === 0) {
    failUsage('dev-lane requires the KeeVault broker credential descriptor');
  }
  validateBrokerCredentialDescriptor(reference);
  if (parsed.checkDescriptor) {
    process.stdout.write(`${JSON.stringify({
      schema: 'apc-dev-lane-descriptor.v1', status: 'available', privateValuesIncluded: false,
    })}\n`);
    return 0;
  }
  if (parsed.targetUrl === null || parsed.factorFile === null) {
    failUsage('dev-lane requires --url HTTPS_TARGET and --factor-file ABSOLUTE_PATH');
  }
  process.env.EXP235_BROKER_CREDENTIAL = '1';
  process.env.EXP235_TARGET_URL = parsed.targetUrl;
  if (parsed.credentialOrigin !== null) process.env.EXP235_CREDENTIAL_ORIGIN = parsed.credentialOrigin;
  if (parsed.allowedOrigins.length > 0) {
    process.env.EXP235_ALLOWED_ORIGINS = parsed.allowedOrigins.join(',');
  }
  process.env.EXP235_INTENT = parsed.intent
    ?? 'authenticate the owner account and perform a fresh authenticated read';
  process.env.EXP235_FACTOR_FILE = parsed.factorFile;
  process.env.EXP195_AUTHENTICATED_OUTER_HOST = '1';
  await import('../research/experiments/exp235-browser-kernel-dev-lane/run-dev-lane.mjs');
  return 0;
}

export async function runApcCli(argv = process.argv.slice(2)) {
  // Also works in a freshly staged packet, before runtime dependencies are installed.
  if (argv[0] === '--version') { process.stdout.write(`apc ${version}\n`); return 0; }
  if (!version.startsWith('0.') || ['--terms', '--license', '--accept-terms', '--terms-status'].includes(argv[0])) {
    const { checkCliTerms } = await import('./apc-terms.mjs');
    const result = await checkCliTerms(argv, manifest);
    if (result !== undefined) return result;
  }
  // 1.0.5: npm 11 runs no package's postinstall unless allowed, so the first command after the terms also brings the default
  // models (solver and scan set) in the background when one is missing, at most every six hours. Never waits; never fails.
  if (!['models', 'setup', 'mcp', '--version', '--terms', '--license', '--accept-terms', '--terms-status'].includes(argv[0])) {
    import('./apc-default-models.mjs').then(({ startDefaultModelsBackground }) => startDefaultModelsBackground()).catch(() => {});
  }
  if (argv[0] === 'help' && ['desktop', 'viewer'].includes(argv[1])) {
    const help = argv[1] === 'desktop' ? await import('./apc-desktop.mjs') : await import('./apc-viewer-api.mjs');
    process.stdout.write(argv[1] === 'desktop' ? help.DESKTOP_HELP : help.VIEWER_HELP);
    return 0;
  }
  if (argv[0] === 'mcp') {   // 1.0.6: an MCP server over stdio; each tool call runs this install's own apc
    const { runMcp } = await import('./apc-mcp.mjs');
    return runMcp(argv.slice(1));
  }
  if (argv[0] === 'desktop') {   // 1.0.1: the desktop app that comes with this install
    const { runDesktop } = await import('./apc-desktop.mjs');
    return runDesktop(argv.slice(1));
  }
  if (argv[0] === 'proxy') {
    const { runProxyCli } = await import('./apc-proxy-cli.mjs');
    return runProxyCli(argv.slice(1));
  }
  if (argv[0] === 'hello') {
    const { runBrowserCli } = await import('./apc-browser-cli.mjs');
    return runBrowserCli([JSON.stringify({ op: 'hello' }), ...argv.slice(1)]);
  }
  if (argv[0] === 'failures') {
    const { runFailuresCli, failureRegistryGitAncestry } = await import('./apc-failures-cli.mjs');
    return runFailuresCli(argv.slice(1), { isAncestor: failureRegistryGitAncestry() });
  }
  if (argv[0] === 'knowledge') {
    const { runKnowledgeCli } = await import('./apc-knowledge-cli.mjs');
    return runKnowledgeCli(argv.slice(1));
  }
  if (argv[0] === 'history') {
    const { runHistoryCli } = await import('./apc-history-cli.mjs');
    return runHistoryCli(argv.slice(1));
  }
  if (argv[0] === 'viewer') {
    const { runViewerCli } = await import('./apc-viewer-api.mjs');
    return await runViewerCli(argv.slice(1));
  }
  if (argv[0] === 'cloud') {
    const { runCloudCli } = await import('./apc-cloud-cli.mjs');
    return runCloudCli(argv.slice(1));
  }
  if (argv[0] === 'drive') {   // UF24: fast mode, off unless the host names a chooser
    const { runDriveCli } = await import('./apc-drive-cli.mjs');
    return await runDriveCli(argv.slice(1));
  }
  if (argv[0] === 'setup' && argv[1] === 'hooks') {
    const { runSetupHooks } = await import('./hostfacts/setup.mjs');
    return await runSetupHooks(argv.slice(2));
  }
  // SIGNINLANE01419 (b): the account lane's browser and its pinned parts (Camoufox, its receipt, uBO, GeoIP) and the
  // pinned Chrome, installed and checked by the engine's own setup and doctor (src/apc-setup.mjs, src/apc-doctor.mjs).
  // Every error text already names `apc setup`; on 0.10.14.18 it was an unknown command (removed 4 Oct, 6c9fa002f, pending
  // P1 activation), so a machine set up after the move had no way to get the account browser (3 Dec 2026).
  if (argv[0] === 'setup') {
    if (argv.length !== 1) failUsage('setup accepts no arguments');
    const [{ setupApc }, { resolveApcPaths }] = await Promise.all([import('./apc-setup.mjs'), import('./apc-paths.mjs')]);
    const paths = resolveApcPaths();
    const result = await setupApc({ paths });
    // SOLVERINSTALL01431: then the challenge solver's models, into the state root the owner reads, so a fresh install
    // has them (the owner, 4 Dec 2026). Pinned files and a pinned lockfile; a failure is said and leaves exit code 1.
    // The account lane's unattended install (internal account-browser-install) never runs this step.
    const { setupSolverStep, solverStateRoot } = await import('./challenge-solver-setup.mjs');
    let solverRoot = null;
    try { solverRoot = solverStateRoot({ settingsFile: paths.settingsFile }); } catch { /* reported below */ }
    const solver = solverRoot === null
      ? { state: 'failed', code: 'solver_store_invalid', message: 'the engine state root could not be read from the settings.' }
      : await setupSolverStep({ stateRoot: solverRoot, log: message => process.stderr.write(message + '\n') });
    // NEMOTRONLANE (round 2, M5): the optional table-reader component's state, one line in the summary — never
    // installed here (it is about 9 GB and asks first; apc models install nemotron is the command that does it).
    let nemotron = null;
    try { nemotron = (await import('./apc-document-nemotron-install.mjs')).nemotronStatus({ env: process.env }); } catch { /* the line is simply absent */ }
    // Each step's message was already written to stderr as it happened (setup's own log); stdout gets the result.
    process.stdout.write(`${setupSummary({ ...result, solver, nemotron })}Desktop app: run apc desktop to open it, or apc viewer for the browser interface.\n`);
    return solver.state === 'failed' ? 1 : 0;
  }
  if (argv[0] === 'doctor') {
    const [{ doctorCommand }, { resolveApcPaths }] = await Promise.all([import('./apc-doctor.mjs'), import('./apc-paths.mjs')]);
    const result = doctorCommand(argv.slice(1), { paths: resolveApcPaths() });
    process.stdout.write(result.output + '\n');
    return result.exitCode;
  }
  if (['clear-profile-lock', 'settings', 'status', 'compact', 'help', '-', '--session', '--json', '--verbose', '--keep-going', '--timeout-ms'].includes(argv[0]) || /^[\[{]/u.test(argv[0]?.trim() ?? '')) {
    const { runBrowserCli } = await import('./apc-browser-cli.mjs');
    return await runBrowserCli(argv);
  }
  if (argv[0] === 'internal') return await runInternal(argv.slice(1));
  if (argv[0] === 'challenge') return await runChallenge(argv.slice(1));
  if (argv[0] === 'view') return await runView(argv.slice(1)); // LIVEVIEW1112
  if (argv[0] === 'brokerFind') {
    const legacy = argv.slice(1);
    return await runBroker(['find', ...legacy]);
  }
  if (argv[0] === 'broker') {
    try { return await runBroker(argv.slice(1)); }
    catch (error) {
      if (error?.code === 'vault_fenced') throw new ApcBrokerCliError(error.code, error.message, 11);
      throw error;
    }
  }
  // TERMDELIV28: terminal and CLI delivery from the bound vault (the retired KeeVault agent-broker's verbs).
  if (argv[0] === 'credentials') return await (await import('./apc-credentials-cli.mjs')).runCredentials(argv.slice(1));
  // Mapped sites without a browser (sign-in and named operations by its own requests, vault custody).
  if (argv[0] === 'site') return await (await import('./apc-mapped-site-cli.mjs')).runSiteCli(argv.slice(1));
  // MODELS0108: the engine's model sets, installed offline as one bundle (apc models install | verify | status).
  if (argv[0] === 'models') return await (await import('./apc-models.mjs')).runModelsCli(argv.slice(1));
  if (argv[0] === 'relay') {
    if (argv.length > 2 || (argv[1] !== undefined && (!/^[a-z0-9][a-z0-9._-]{0,63}$/iu.test(argv[1]) || /^\d{4}$/u.test(argv[1]))))
      failUsage('relay accepts one optional session label; enter the PIN only in the Relay tab');
    if (!process.stdin.isTTY || !process.stdout.isTTY) failUsage('relay requires an interactive terminal');
    const { runApcTui } = await import('./apc-broker-tui.mjs');
    const { createRelayPanel } = await import('./apc-relay-panel.mjs');
    await runApcTui({ initialSection: 'relay', relayPanel: createRelayPanel({ sessionLabel: argv[1] ?? null }) });
    return 0;
  }
  if (argv[0] === 'dev-lane') return await runDevLane(argv.slice(1));
  if ((argv.length === 0 && process.stdout.isTTY) || ['settings', 'accounts'].includes(argv[0])) {
    if (argv.length > 1) failUsage('settings and accounts open interactive panels and accept no arguments');
    if (!process.stdout.isTTY) failUsage('settings and accounts require an interactive terminal');
    const { runApcTui } = await import('./apc-broker-tui.mjs');
    await runApcTui({ initialSection: argv[0] === 'settings' ? 'engine' : argv[0] === 'accounts' ? 'accounts' : 'broker' });
    return 0;
  }
  const { helpText, runCli } = await import('./uwc.mjs');
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    process.stdout.write(brokerHelp(helpText()));
    return 0;
  }
  try {
    return await runCli(argv);
  } catch (error) {
    // CLIFAST30: loaded here, not at the top: a static import pulled the coordinator's whole graph (the browser kernel's
    // runtime, surface model and actions, ~0.6 s) into every `apc` call; runCli has loaded the module by the time it throws.
    const { CoordinatorProcessLeaseError } = await import('./coordinator-process-lease.mjs');
    if (error instanceof CoordinatorProcessLeaseError) {
      throw new ApcBrokerCliError(error.code, error.message, 9);
    }
    throw error;
  }
}

async function runBrokerVault(argv) {
  const { ApCBrokerVault } = await import('./apc-broker-vault.mjs');
  const os = await import('node:os');
  const stateRoot = resolveLegacyApcPaths({ home: os.homedir }).brokerLiteralRoot;
  const vaultPath = process.env.APC_BROKER_VAULT ?? `${stateRoot}/vault.kdbx`;
  const action = argv[0] ?? 'summary';
  const asJson = argv.includes('--json');
  const passphrase = process.env.APC_BROKER_PASSPHRASE;
  const { inspect } = await import('node:util');
  const out = payload => {
    process.stdout.write(`${asJson ? JSON.stringify(payload, null, 2) : inspect(payload, { depth: 6, colors: true })}\n`);
    return 0;
  };
  if (!passphrase) {
    process.stderr.write('APC_BROKER_PASSPHRASE is not set — the vault surface requires it (blind interactive entry arrives with the TUI).\n');
    return 2;
  }
  let vault;
  try {
    vault = await ApCBrokerVault.open(vaultPath, {
      passphrase,
      keyFile: process.env.APC_BROKER_KEYFILE,
    });
  } catch (error) {
    process.stderr.write(`vault unavailable (${vaultPath}): ${error?.message ?? error}\n`);
    return 2;
  }
  try {
    if (action === 'summary' || action === 'list') {
      const listing = vault.list();
      const { brokerDisplaySite } = await import('./apc-broker-site.mjs');
      return out({ vault: vaultPath, ...listing,
        entries: listing.entries.map(entry => ({ ...entry, origin: brokerDisplaySite(entry.origin) })) });
    }
    if (action === 'audit') return out({ vault: vaultPath, ...vault.audit() });
    process.stderr.write(`unknown vault action: ${action} (summary | list | audit)\n`);
    return 2;
  } finally {
    vault.lock();
  }
}

function isDirectEntrypoint(candidate) {
  if (!candidate) return false;
  try {
    return realpathSync(path.resolve(candidate))
      === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

const invokedDirectly = isDirectEntrypoint(process.argv[1]);
if (invokedDirectly) {
  try {
    if (process.argv?.[2] === 'drive' && process.env.NODE_USE_SYSTEM_CA !== undefined) {
      const { replaceDriveProcess } = await import('./apc-drive-process.mjs');
      await replaceDriveProcess();
    }
    process.exitCode = await runApcCli();
  } catch (error) {
    const known = typeof error?.code === 'string' && Number.isInteger(error?.exitCode);
    process.stderr.write(`${JSON.stringify({
      schema: 'uwc-error.v1',
      product: 'Application Protocol Compiler',
      cli: 'apc',
      version,
      status: 'error',
      reasonCode: known ? error.code : 'internal_error',
      message: error?.message ?? 'APC command failed safely',
      ...(known && error.diagnostic ? { diagnostic: error.diagnostic } : {}),
    })}\n`);
    process.exitCode = known ? error.exitCode : 5;
  }
  await flushCliOutput();
  process.exit(process.exitCode);
}
