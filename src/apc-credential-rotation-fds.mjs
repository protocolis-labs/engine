import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { childEnv, refuse } from './apc-credentials-cli.mjs';

const adapter = fileURLToPath(new URL('./apc-credential-rotation-fds.py', import.meta.url));

// stdout/stderr and stdin of the selected command are closed to the caller.
// A process group also bounds a child or descendant that holds a frame open.
export async function runRotationChild(mode, command, timeoutMs, beforeWrite) {
  const child = spawn('/usr/bin/python3', ['-I', adapter, mode, ...command], {
    detached:true, env:childEnv(), stdio:['ignore', 'ignore', 'ignore', 'pipe', 'pipe'],
  });
  const frame = Buffer.alloc(44);
  let length = 0, failure, released = false, eof = false;
  let closed = false;
  const halt = error => {
    if (closed) return;
    failure ??= error;
    if (child.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* exited */ } }
    child.stdio[3]?.destroy();
    child.stdio[4]?.destroy();
  };
  const timeout = setTimeout(() => halt('rotation_timeout'), timeoutMs);
  const a = child.stdio[3], b = child.stdio[4];
  const send = (stream, bytes) => stream.end(bytes, () => bytes.fill(0));
  a.on('error', () => halt('rotation_child_failed'));
  b.on('error', () => halt('rotation_child_failed'));
  if (mode === 'stage') {
    b.on('data', chunk => {
      if (length + chunk.length > frame.length) halt('rotation_frame_invalid');
      else { chunk.copy(frame, length); length += chunk.length; }
      chunk.fill(0);
    });
    b.on('end', () => { eof = true; });
  }
  const completion = new Promise(resolve => {
    child.once('error', () => halt('rotation_child_failed'));
    child.once('close', code => { closed = true; resolve(code); });
  });
  let authorizationError;
  child.once('spawn', async () => {
    try {
      const values = await beforeWrite();
      if (failure || closed) { for (const bytes of values) bytes.fill(0); return; }
      send(a, values[0]);
      if (mode === 'reopen') send(b, values[1]);
      released = true;
    } catch (error) { authorizationError = error; halt('rotation_child_failed'); }
  });
  try {
    const code = await completion;
    if (authorizationError) throw authorizationError;
    if (failure) refuse(failure, 'The rotation child did not finish with a valid frame.');
    if (code !== 0 || !released) refuse('rotation_child_failed', 'The rotation child failed.');
    if (mode === 'stage' && !eof) refuse('rotation_frame_invalid', 'The replacement frame was incomplete.');
    return Buffer.from(frame.subarray(0, length));
  } finally { clearTimeout(timeout); frame.fill(0); }
}
