// Pipe-compatible transport for TCL. The native driver carries only an opaque
// nested CDP string: no DOM object is parsed, walked, or retained in the owner.
// The worker constructs commands and owns all graph decoding/classification.
import { MessageChannel } from 'node:worker_threads';

export function createRootClosureRelay({ openSession, targetId, current } = {}) {
  const { port1, port2 } = new MessageChannel();
  let session = null, attached = null, closed = false, opening = null;
  const active = () => { try { return !closed && current?.() === true; } catch { return false; } };
  const stop = () => {
    if (closed) return;
    closed = true;
    session?.removeListener?.('Target.receivedMessageFromTarget', receive);
    if (session && attached) void session.send('Target.detachFromTarget', { sessionId: attached }).catch(() => {});
    void Promise.resolve(session?.detach?.()).catch(() => {});
    port1.close(); port2.close();
  };
  const receive = event => {
    if (!active()) { stop(); return; }
    if (event?.sessionId !== attached) return;
    // O(1) length fence before structured clone; UTF-8 accounting and parsing
    // stay in the cancellable worker. 16 MiB of code units is conservative.
    if (typeof event.message !== 'string' || event.message.length > 16 * 1024 * 1024) {
      port1.postMessage({ failed: 'root_payload_cap' }); stop(); return;
    }
    port1.postMessage({ raw: event.message });
  };
  const open = () => opening ??= (async () => {
    if (!active()) throw new Error('root_binding_changed');
    session = await openSession();
    if (!active()) { void Promise.resolve(session?.detach?.()).catch(() => {}); stop(); throw new Error('root_binding_changed'); }
    session.on('Target.receivedMessageFromTarget', receive);
    const result = await session.send('Target.attachToTarget', { targetId, flatten: false });
    attached = result?.sessionId;
    if (!active() || typeof attached !== 'string' || !attached) {
      if (closed && attached) void session.send('Target.detachFromTarget', { sessionId: attached }).catch(() => {});
      stop(); throw new Error('root_binding_changed');
    }
  })();
  port1.on('message', async message => {
    try {
      if (message?.close === true) { stop(); return; }
      if (typeof message?.raw !== 'string' || message.raw.length > 1024) throw new Error('invalid command');
      await open();
      if (!active()) throw new Error('root_binding_changed');
      // A trusted worker owns this dedicated nested session. No page/caller
      // command, flattened driver reply or protocol object enters this port.
      await session.send('Target.sendMessageToTarget', { sessionId: attached, message: message.raw });
    } catch { if (!closed) port1.postMessage({ failed: 'root_acquisition_failed' }); stop(); }
  });
  port1.on('close', stop);
  port1.unref(); port2.unref();
  return Object.freeze({ descriptor: { moduleURL: new URL('./browser-root-closure-relay-session.mjs', import.meta.url).href,
    options: { port: port2 } },
    // Explicit gated start overlaps small native-session metadata with cold
    // worker startup. It performs no graph read and does not await readiness.
    start() { void open().catch(() => { if (!closed) port1.postMessage({ failed: 'root_acquisition_failed' }); stop(); }); },
    close: stop });
}
