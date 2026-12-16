// AGENTPAYS01431: a request that waits for the person reaches the person. The owner, 4 Dec 2026: "5 fucking requests
// that don't even appear". One desktop notification per waiting request, best-effort, never blocking. Nothing secret:
// the site's name and what kind of request it is. Off on the hosted service, under the test runner
// (NODE_TEST_CONTEXT), and with APC_PERSON_NOTIFY=off.
import { spawn } from 'node:child_process';
import { isHosted } from './apc-hosted.mjs';

const clean = text => `${text ?? ''}`.replace(/[\u0000-\u001f\u007f]+/gu, ' ').slice(0, 200);

export function notifyPerson(title, body, { platform = process.platform, env = process.env, run = spawn } = {}) {
  if (env.APC_PERSON_NOTIFY === 'off' || env.NODE_TEST_CONTEXT || isHosted()) return false;
  const [t, b] = [clean(title), clean(body)];
  const command = platform === 'linux' ? ['notify-send', ['-a', 'APC', t, b]]
    // The words travel as arguments, never inside the script: nothing a site's name holds can run as AppleScript.
    : platform === 'darwin' ? ['osascript', ['-e', 'on run argv', '-e', 'display notification (item 2 of argv) with title (item 1 of argv)', '-e', 'end run', t, b]]
      : null;
  if (!command) return false;
  try {
    const child = run(command[0], command[1], { detached: true, stdio: 'ignore', shell: false, windowsHide: true });
    child.on?.('error', () => {});
    child.unref?.();
    return true;
  } catch { return false; }
}
