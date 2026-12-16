// Worker-owned nested CDP endpoint over an opaque pipe relay. The parent may
// carry a string, but never materializes the untrusted DOM graph as an object.
import { isMainThread, MessagePort } from 'node:worker_threads';
const fail = code => Object.assign(new Error(code), { code });
const CAP = 16 * 1024 * 1024;
export async function openRootClosureSession({ port } = {}) {
  if (isMainThread || !(port instanceof MessagePort)) throw fail('root_execution_boundary_unavailable');
  let stage = 0, serial = 0, payloadBytes = 0, closed = false;
  const pending = new Map();
  const refuse = code => {
    if (closed) return;
    closed = true;
    for (const waiter of pending.values()) waiter.reject(fail(code));
    pending.clear(); port.postMessage({ close: true }); port.close();
  };
  port.on('close', () => refuse('root_acquisition_failed'));
  port.on('message', message => {
    if (closed) return;
    if (message?.failed) { refuse(message.failed === 'root_payload_cap' ? message.failed : 'root_acquisition_failed'); return; }
    const raw = message?.raw, remaining = CAP - payloadBytes;
    if (typeof raw !== 'string') { refuse('root_acquisition_failed'); return; }
    if (raw.length > remaining) { refuse('root_payload_cap'); return; }
    const bytes = Buffer.byteLength(raw, 'utf8');
    if (bytes > remaining) { refuse('root_payload_cap'); return; }
    let parsed;
    try { parsed = JSON.parse(raw); } catch { refuse('root_acquisition_failed'); return; }
    const waiter = pending.get(parsed?.id);
    if (!waiter) return;
    payloadBytes += bytes; pending.delete(parsed.id);
    if (parsed.error || !parsed.result || typeof parsed.result !== 'object') waiter.reject(fail('root_acquisition_failed'));
    else waiter.resolve(parsed.result);
  });
  return {
    get payloadBytes() { return payloadBytes; },
    send(method, params) {
      if (closed) return Promise.reject(fail('root_acquisition_failed'));
      if (stage === 0 && method === 'Page.getFrameTree' && params === undefined) stage = 1;
      else if (stage === 1 && method === 'DOM.getDocument' && params?.depth === -1 && params?.pierce === true
        && Object.keys(params).length === 2) stage = 2;
      // The frame tree once more, after the document: the read's closing bracket.
      else if (stage === 2 && method === 'Page.getFrameTree' && params === undefined) stage = 3;
      else return Promise.reject(fail('root_acquisition_failed'));
      return new Promise((resolve, reject) => {
        const id = ++serial; pending.set(id, { resolve, reject });
        port.postMessage({ raw: JSON.stringify({ id, method, ...(params ? { params } : {}) }) });
      });
    },
    detach() { refuse('root_acquisition_failed'); },
  };
}
