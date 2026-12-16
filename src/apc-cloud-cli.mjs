import { connectCloudKey } from './apc-device-connect.mjs';
import { promptAccessKey } from './apc-key-prompt.mjs';
import { readCloudSettings } from './apc-settings.mjs';
// Explicit cloud diagnostics/control uses the local broker's origin-bound saved key.
import { cloudAccount, runCloudControl } from './apc-cloud-route.mjs';
export const CLOUD_HELP = `apc cloud connect | models | status | settings [--json JSON] | history | detail RUN_ID | export | pending | poll RUN_ID

Use apc cloud connect and paste the key from your email for the confirmed cloud address.
The key never belongs in command arguments. These explicit cloud commands do not change Where APC runs.
For hosted tasks choose APC Cloud there, then use apc drive [--mode standard|auto|lean] [--url URL] -- TASK.
The request route determines whether the hosted agent or a single operation runs.
A single page command can use the current standalone /v1/do route. New-protocol linked continuation requires an explicitly available handback.
After an uncertain submission use pending/poll/history; do not repeat the task automatically.`;
export async function runCloudCli(argv, { env = process.env, fetchImpl = fetch, write = text => process.stdout.write(text), prompt = promptAccessKey } = {}) {
  const args = [...argv], action = args.shift() ?? 'help';
  const fail = message => { write(`${JSON.stringify({ ok: false, code: 'usage_error', error: message })}\n`); return 2; };
  if (['help', '--help', '-h'].includes(action)) { if (args.length) return fail('Use apc cloud help.'); write(`${CLOUD_HELP}\n`); return 0; }
  if (action === 'connect') {
    if (args.length) return fail('Connect reads the key privately from standard input; do not pass it as an argument.');
    const origin = new URL(readCloudSettings({env}).url).origin;
    write(`Connect to ${origin}.\n`);
    try { const key = await prompt(); await connectCloudKey(key, {env, for:origin}, fetchImpl); write(JSON.stringify({ok:true, connected:true})+'\n'); return 0; }
    catch (error) { write(JSON.stringify({ok:false, code:error.code ?? 'connect_failed', error:error.message})+'\n'); return 2; }
  }
  if (!['models', 'status', 'settings', 'history', 'detail', 'export', 'pending', 'poll'].includes(action)) return fail('Unsupported cloud command. Use apc cloud help.');
  let runId, body;
  if (['detail', 'poll'].includes(action)) { runId = args.shift(); if (typeof runId !== 'string' || !/^[A-Za-z0-9_-]{1,100}$/u.test(runId)) return fail('A valid run ID is required.'); }
  if (action === 'settings' && args[0] === '--json') {
    args.shift(); const text = args.shift();
    try { body = JSON.parse(text); } catch { return fail('Settings --json requires one JSON object.'); }
    if (!body || typeof body !== 'object' || Array.isArray(body)) return fail('Settings --json requires one JSON object.');
  } else if (args[0] === '--json') args.shift();
  if (args.length) return fail('Unexpected cloud arguments. Use apc cloud help.');
  const route = cloudAccount({ env });
  if (!route) { write(`${JSON.stringify({ ok: false, code: 'cloud_key_missing', error: 'Save the platform API key in Engine settings for the confirmed cloud origin first.' })}\n`); return 2; }
  return runCloudControl({ route, action, runId, body, fetchImpl, write });
}
