import { execFile } from 'node:child_process';
import { readdirSync, statSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);
// An instance signature is one folder name under the runtime folder, never a path.
const SIGNATURE = /^[A-Za-z0-9_.-]{1,128}$/u;
const hyprctlFor = signature => async args => (await exec('hyprctl', args, { timeout: 1_000, maxBuffer: 4 * 1024 * 1024,
  env: { ...process.env, HYPRLAND_INSTANCE_SIGNATURE: signature } })).stdout;

// FRICTION01431 (round 4, the routing seat's finding on this machine): a shell can carry a HYPRLAND_INSTANCE_SIGNATURE
// whose compositor is gone (its socket file stays and refuses), beside the instance the person is looking at.
// Hyprland keeps its instances in $XDG_RUNTIME_DIR/hypr/<signature>/, else /run/user/<uid>/hypr/<signature>/.
export function hyprlandRuntimeRoot(env = process.env) {
  const base = env.XDG_RUNTIME_DIR || (typeof process.getuid === 'function' ? `/run/user/${process.getuid()}` : null);
  return base ? path.join(base, 'hypr') : null;
}

// Whether an instance's request socket answers: a connection is accepted (a dead compositor's socket refuses).
export function socketAnswers(file, { timeoutMs = 300 } = {}) {
  return new Promise(resolve => {
    let timer = null;
    const socket = net.createConnection({ path: file });
    const done = answer => { clearTimeout(timer); socket.destroy(); resolve(answer); };
    timer = setTimeout(() => done(false), timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}

function listInstances(root) {
  let rows;
  try { rows = readdirSync(root, { withFileTypes: true }); } catch { return []; }
  return rows.filter(row => row.isDirectory()).map(row => {
    try { return { signature: row.name, mtimeMs: statSync(path.join(root, row.name, '.socket.sock')).mtimeMs }; } catch { return null; }
  }).filter(Boolean);
}

// The instance to speak to: the environment's, when its socket answers; otherwise the one under the runtime folder whose
// socket answers (the newest if several do). Never a dead one: when none answers, no signature, and the reason.
export async function hyprlandInstance({ env = process.env, root = hyprlandRuntimeRoot(env), answers = socketAnswers,
  list = listInstances } = {}) {
  const named = env.HYPRLAND_INSTANCE_SIGNATURE;
  if (typeof named !== 'string' || named === '') return { signature: null, reason: 'not_hyprland' };
  if (!root) return { signature: null, reason: 'no_runtime_folder' };
  if (SIGNATURE.test(named) && await answers(path.join(root, named, '.socket.sock'))) return { signature: named, from: 'environment' };
  const live = [];
  for (const row of list(root)) {
    if (row.signature === named || !SIGNATURE.test(row.signature)) continue;
    if (await answers(path.join(root, row.signature, '.socket.sock'))) live.push(row);
  }
  live.sort((a, b) => (b.mtimeMs - a.mtimeMs) || (a.signature < b.signature ? 1 : -1));
  return live.length ? { signature: live[0].signature, from: 'runtime_folder', stale: named }
    : { signature: null, reason: 'no_instance_answers', stale: named };
}

export const HYPRLAND_UNREACHABLE_WHY = 'The browser window could not be confirmed visible on the desktop: no Hyprland instance '
  + 'answered on its socket (HYPRLAND_INSTANCE_SIGNATURE names one that is not running, and no other is).';

// A PID identifies the session's browser. If it owns several compositor windows,
// CDP's windowId cannot tell us which Hyprland address belongs to this page.
// `run` is hyprctl itself (tests give a synthetic one); by default it speaks to the instance hyprlandInstance chose.
export async function presentHyprlandWindow(pid, check, run = null, { instance = hyprlandInstance } = {}) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  if (run === null) {
    const found = await instance();
    if (!found?.signature) {
      throw Object.assign(new Error('no Hyprland instance answers'), { code: 'hyprland_unreachable', why: HYPRLAND_UNREACHABLE_WHY });
    }
    run = hyprctlFor(found.signature);
  }
  const read = async name => JSON.parse(await run(['-j', name]));
  const dispatch = async expression => {
    check();
    return (await run(['dispatch', expression])).trim() === 'ok';
  };
  const clients = (await read('clients')).filter(client => client.pid === pid);
  if (clients.length !== 1) return false;
  const { address, workspace } = clients[0];
  if (typeof address !== 'string' || !/^0x[0-9a-f]+$/iu.test(address) || typeof workspace?.name !== 'string') return false;
  let workspaceId = workspace.id;
  if (workspace.name.startsWith('special:')) {
    workspaceId = (await read('activeworkspace')).id;
    if (!Number.isSafeInteger(workspaceId) || workspaceId <= 0) return false;
    if (!await dispatch(`hl.dsp.window.move({ workspace = "${workspaceId}", follow = true, window = "address:${address}" })`)) return false;
  }
  if (!await dispatch(`hl.dsp.focus({ window = "address:${address}" })`)) return false;
  const focused = await read('activewindow');
  const active = await read('activeworkspace');
  return focused?.pid === pid && focused.address === address && focused.mapped === true && focused.hidden === false
    && typeof focused.workspace?.name === 'string' && !focused.workspace.name.startsWith('special:')
    && Number.isSafeInteger(workspaceId) && workspaceId > 0 && focused.workspace.id === workspaceId && active?.id === workspaceId;
}
