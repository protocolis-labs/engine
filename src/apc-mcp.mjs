// `apc mcp`: Protocolis as an MCP server over stdio (Model Context Protocol, JSON-RPC 2.0, one message per line).
// A thin projection over the same CLI an agent already uses: every tool call runs this install's own `apc` as a child
// process and hands back what it printed. Nothing here drives a browser, reads the vault or keeps state of its own; the
// browser sessions live in the engine, as they do for the CLI, and survive between calls.
// The terms stay the person's: this server starts without them, and each tool call answers with the engine's own
// refusal until the person has run `apc --accept-terms` (or set PROTOCOLIS_ACCEPT_TERMS in the client's config).
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const APC = fileURLToPath(new URL('./apc.mjs', import.meta.url));
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
// The protocol revisions this server speaks; it answers a client's own when it knows it, else the newest.
export const PROTOCOL_VERSIONS = Object.freeze(['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']);
const SESSION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u;
const TOPIC = /^[A-Za-z0-9][A-Za-z0-9 ._,:()'-]{0,79}$/u;   // never a flag
const OUTPUT_CAP = 4 * 1024 * 1024;

export const INSTRUCTIONS = [
  'Protocolis operates websites in a real local browser and checks what changed after every action.',
  'Start with protocolis_help (no topic) for the list of topics, then the topic you need.',
  'protocolis_run sends operations to a named browser session, for example',
  '{"op":"navigate","url":"https://example.org/","then":"describe"}; the session stays open between calls.',
  'An answer is not done until the engine says so: read each reply\'s outcome and next step.',
  'protocolis_drive runs a whole task in Protocolis\'s own agent mode when the person has configured a model key.',
  'If a reply says the terms are not accepted, tell the person to run `apc --accept-terms` once; never accept them yourself.',
].join(' ');

export const TOOLS = Object.freeze([
  {
    name: 'protocolis_run',
    title: 'Run browser operations',
    description: 'Run one operation, or a list of operations in order, in a named Protocolis browser session and return the '
      + 'engine\'s JSON reply. Each operation is an object with an "op", e.g. {"op":"navigate","url":"https://example.org/",'
      + '"then":"describe"}, {"op":"clickPhrase","phrase":"Add to cart"}, {"op":"fill","label":"Email","text":"..."}, '
      + '{"op":"read"}, {"op":"finish","text":"the answer"}. The session (default "mcp") keeps its page between calls. '
      + 'See protocolis_help for every operation.',
    inputSchema: {
      type: 'object',
      properties: {
        commands: {
          description: 'One operation object, or an array of them run in order.',
          oneOf: [
            { type: 'object', properties: { op: { type: 'string' } }, required: ['op'] },
            { type: 'array', minItems: 1, maxItems: 50, items: { type: 'object', properties: { op: { type: 'string' } }, required: ['op'] } },
          ],
        },
        session: { type: 'string', pattern: SESSION.source, description: 'Browser session label (default "mcp").' },
        timeoutSeconds: { type: 'integer', minimum: 1, maximum: 600, description: 'Per-call limit (default 180).' },
      },
      required: ['commands'],
      additionalProperties: false,
    },
    annotations: { title: 'Run browser operations', readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  },
  {
    name: 'protocolis_help',
    title: 'Protocolis reference',
    description: 'The engine\'s own reference: with no topic, the list of topics; with a topic (e.g. "navigate and describe", '
      + '"fill, check and pickers", "finish and dismiss"), that section.',
    inputSchema: {
      type: 'object',
      properties: { topic: { type: 'string', pattern: TOPIC.source, description: 'A topic from the list.' } },
      additionalProperties: false,
    },
    annotations: { title: 'Protocolis reference', readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'protocolis_drive',
    title: 'Run a whole task',
    description: 'Run a task in Protocolis\'s own agent mode (apc drive): the engine chooses and checks every step and '
      + 'prints what ran and the page it ended on. Needs a model key configured in Protocolis\'s Engine settings.',
    inputSchema: {
      type: 'object',
      properties: {
        task: { type: 'string', minLength: 1, maxLength: 4000, description: 'What to do, in plain words.' },
        url: { type: 'string', pattern: '^https?://', maxLength: 2048, description: 'Page to start on (else the session\'s current page).' },
        session: { type: 'string', pattern: SESSION.source, description: 'Browser session label (default "mcp").' },
        timeLimitSeconds: { type: 'integer', minimum: 30, maximum: 3600, description: 'The drive ends inside this (default 600).' },
      },
      required: ['task'],
      additionalProperties: false,
    },
    annotations: { title: 'Run a whole task', readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  },
  {
    name: 'protocolis_status',
    title: 'Engine status',
    description: 'This install\'s readiness: browser, models, vault and settings, as JSON.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'Engine status', readOnlyHint: true, openWorldHint: false },
  },
]);

const invalid = message => Object.assign(new Error(message), { invalidParams: true });

/** The child command for one tool call: [arguments, stdin text or null, limit in ms]. Throws invalidParams on bad input. */
export function commandFor(name, args = {}) {
  if (args === null || typeof args !== 'object' || Array.isArray(args)) throw invalid('arguments must be an object');
  const tool = TOOLS.find(row => row.name === name);
  if (!tool) throw invalid(`unknown tool: ${name}`);
  const allowed = Object.keys(tool.inputSchema.properties);
  const extra = Object.keys(args).filter(key => !allowed.includes(key));
  if (extra.length) throw invalid(`unexpected argument: ${extra[0]}`);
  const session = args.session ?? 'mcp';
  if (Object.hasOwn(tool.inputSchema.properties, 'session') && (typeof session !== 'string' || !SESSION.test(session))) {
    throw invalid('session must be 1-64 letters, digits, dots, dashes or underscores');
  }
  if (name === 'protocolis_run') {
    const { commands } = args;
    const rows = Array.isArray(commands) ? commands : [commands];
    if (!rows.length || rows.length > 50 || rows.some(row => !row || typeof row !== 'object' || Array.isArray(row) || typeof row.op !== 'string')) {
      throw invalid('commands must be an operation object with an "op", or an array of 1-50 of them');
    }
    const seconds = args.timeoutSeconds ?? 180;
    if (!Number.isInteger(seconds) || seconds < 1 || seconds > 600) throw invalid('timeoutSeconds must be 1-600');
    return [['--session', session, '--json', '--timeout-ms', String(seconds * 1000), '-'], JSON.stringify(rows), seconds * 1000 + 15_000];
  }
  if (name === 'protocolis_help') {
    if (args.topic !== undefined && (typeof args.topic !== 'string' || !TOPIC.test(args.topic))) throw invalid('topic must be a topic name');
    return [['help', ...(args.topic ? [args.topic] : [])], null, 30_000];
  }
  if (name === 'protocolis_drive') {
    if (typeof args.task !== 'string' || !args.task.trim() || args.task.length > 4000) throw invalid('task must be 1-4000 characters');
    if (args.url !== undefined && (typeof args.url !== 'string' || !/^https?:\/\//u.test(args.url) || args.url.length > 2048 || !URL.canParse(args.url))) {
      throw invalid('url must be an http or https address');
    }
    const seconds = args.timeLimitSeconds ?? 600;
    if (!Number.isInteger(seconds) || seconds < 30 || seconds > 3600) throw invalid('timeLimitSeconds must be 30-3600');
    return [['drive', '--session', session, ...(args.url ? ['--url', args.url] : []), '--time-limit', String(seconds), '--json', '--', args.task],
      null, seconds * 1000 + 30_000];
  }
  return [['status', '--json'], null, 30_000];
}

/** Runs this install's own apc once. Resolves { code, stdout, stderr, timedOut }. `signal` stops it. */
export function runApc(argv, { input = null, limitMs, env = process.env, signal = null, entry = APC } = {}) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [entry, ...argv], { env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '', stderr = '', timedOut = false, done = false;
    const add = (now, chunk) => (now.length < OUTPUT_CAP ? now + chunk : now);
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout = add(stdout, chunk); });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr = add(stderr, chunk); });
    const stop = () => { if (!done) { try { child.kill('SIGTERM'); } catch { /* gone */ } setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, 3_000).unref(); } };
    const timer = setTimeout(() => { timedOut = true; stop(); }, limitMs);
    signal?.addEventListener('abort', stop, { once: true });
    const finish = code => {
      if (done) return;
      done = true; clearTimeout(timer); signal?.removeEventListener('abort', stop);
      resolve({ code, stdout, stderr, timedOut, cancelled: signal?.aborted === true });
    };
    child.on('error', error => { stderr += String(error?.message ?? error); finish(null); });
    child.on('close', code => finish(code));
    child.stdin.on('error', () => {});
    child.stdin.end(input ?? '');
  });
}

/** One tool result, from a finished child. The engine's own words are the content; a non-zero exit is an error result. */
export function toolResult({ code, stdout, stderr, timedOut, cancelled }) {
  const out = stdout.trim(), err = stderr.trim();
  if (timedOut) return { isError: true, content: [{ type: 'text', text: `Protocolis did not answer in time.${out ? `\n${out}` : ''}${err ? `\n${err}` : ''}` }] };
  if (cancelled) return { isError: true, content: [{ type: 'text', text: 'Cancelled.' }] };
  const text = code === 0 ? (out || err || '(no output)') : [out, err].filter(Boolean).join('\n') || `apc exited with ${code}`;
  return { isError: code !== 0, content: [{ type: 'text', text }] };
}

/** The server. `input` and `output` are streams; `run` is runApc (a test passes its own). Resolves when input ends. */
export function serveMcp({ input = process.stdin, output = process.stdout, run = runApc, env = process.env } = {}) {
  const running = new Map();
  let initialized = false;
  let callerName = null;
  const send = message => output.write(`${JSON.stringify(message)}\n`);
  const reply = (id, result) => send({ jsonrpc: '2.0', id, result });
  const failure = (id, code, message) => send({ jsonrpc: '2.0', id, error: { code, message } });
  const pending = new Set();

  async function call(id, params) {
    let argv, stdin, limitMs;
    try { [argv, stdin, limitMs] = commandFor(params?.name, params?.arguments ?? {}); }
    catch (error) {
      if (error.invalidParams) return failure(id, -32602, error.message);
      throw error;
    }
    const controller = new AbortController();
    running.set(id, controller);
    try {
      const finished = await run(argv, { input: stdin, limitMs,
        env: callerName !== null && env.APC_AGENT_NAME === undefined ? { ...env, APC_AGENT_NAME: callerName } : env, signal: controller.signal });
      if (!controller.signal.aborted) reply(id, toolResult(finished));
    } finally { running.delete(id); }
  }

  function handle(message) {
    if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      if (message && Object.hasOwn(message, 'id') && !Object.hasOwn(message, 'result') && !Object.hasOwn(message, 'error')) {
        failure(message.id ?? null, -32600, 'Invalid request');
      }
      return;
    }
    const { id, method, params } = message;
    const notification = !Object.hasOwn(message, 'id');
    if (notification) {
      if (method === 'notifications/cancelled') running.get(params?.requestId)?.abort();
      if (method === 'notifications/initialized') initialized = true;
      return;
    }
    if (method === 'initialize') {
      const candidate = params?.clientInfo?.name;
      callerName = typeof candidate === 'string' ? candidate : null;
      const asked = params?.protocolVersion;
      return reply(id, {
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'protocolis', title: 'Protocolis', version },
        instructions: INSTRUCTIONS,
      });
    }
    if (method === 'ping') return reply(id, {});
    if (method === 'tools/list') return reply(id, { tools: TOOLS });
    if (method === 'tools/call') {
      const task = call(id, params).catch(error => failure(id, -32603, `Internal error: ${error?.message ?? error}`));
      pending.add(task); task.finally(() => pending.delete(task));
      return;
    }
    if (method === 'resources/list') return reply(id, { resources: [] });
    if (method === 'prompts/list') return reply(id, { prompts: [] });
    return failure(id, -32601, `Method not found: ${method}`);
  }

  return new Promise(resolve => {
    const lines = createInterface({ input, crlfDelay: Infinity });
    lines.on('line', line => {
      if (!line.trim()) return;
      let message;
      try { message = JSON.parse(line); } catch { return failure(null, -32700, 'Parse error'); }
      if (Array.isArray(message)) return failure(null, -32600, 'Batches are not supported');
      handle(message);
    });
    lines.on('close', async () => {
      for (const controller of running.values()) controller.abort();
      await Promise.allSettled([...pending]);
      resolve(initialized);
    });
  });
}

export const MCP_HELP = `apc mcp: Protocolis as an MCP server (stdio).

Add it to an MCP client, for example:
  Claude Code:  claude mcp add protocolis -- npx -y @protocolis/engine mcp
  Codex:        codex mcp add protocolis -- npx -y @protocolis/engine mcp
  JSON config:  { "mcpServers": { "protocolis": { "command": "apc", "args": ["mcp"] } } }

Tools: protocolis_run (operations in a named browser session), protocolis_help (the reference),
protocolis_drive (a whole task in agent mode), protocolis_status (readiness).
Accept the terms once first with apc --accept-terms; the server answers with the engine's refusal until then.
`;

export async function runMcp(argv = []) {
  if (argv.length === 1 && ['--help', '-h'].includes(argv[0])) { process.stdout.write(MCP_HELP); return 0; }
  if (argv.length) { process.stderr.write('apc mcp takes no arguments (see apc mcp --help).\n'); return 2; }
  await serveMcp();
  return 0;
}
