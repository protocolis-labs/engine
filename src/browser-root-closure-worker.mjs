// No raw protocol graph crosses this boundary. Both transport decoding and
// traversal run here; the owner can terminate even synchronous CPU work.
import { parentPort, workerData } from 'node:worker_threads';
import { rootClosureNow, fallback } from './browser-root-closure-data.mjs';
import { inspectFrameTree, classifyRootClosure } from './browser-root-closure-graph.mjs';
import { boundedJSONBytes, ROOT_PAYLOAD_CAP } from './browser-root-closure-size.mjs';
async function execute(data, checkpoint) {
const { measurement: m, start, deadline, sessionWorker } = data;
const expired = () => rootClosureNow() >= deadline;
let session, payloadBytes = null, payloadBytesLowerBound = null, result;
try {
  const factory = await import(sessionWorker.moduleURL);
  session = await factory.openRootClosureSession(sessionWorker.options);
  if (expired()) throw Object.assign(new Error(), { code: 'root_acquisition_timeout' });
  const frameReply = await session.send('Page.getFrameTree');
  payloadBytes = boundedJSONBytes(frameReply, ROOT_PAYLOAD_CAP, expired);
  inspectFrameTree(frameReply, m, expired);
  if (!(await checkpoint()) || expired()) throw Object.assign(new Error(), { code: 'root_acquisition_timeout' });
  const docReply = await session.send('DOM.getDocument', { depth: -1, pierce: true });
  // Size before graph processing or serialization. No byte scan of a string
  // whose O(1) length already proves it cannot fit in the remaining cap.
  payloadBytes += boundedJSONBytes(docReply, ROOT_PAYLOAD_CAP - payloadBytes, expired);
  // Closing bracket: every frame's document identity after the read equals the one before it.
  const frameReplyAfter = await session.send('Page.getFrameTree');
  payloadBytes += boundedJSONBytes(frameReplyAfter, ROOT_PAYLOAD_CAP - payloadBytes, expired);
  inspectFrameTree(frameReplyAfter, m, expired);
  if (Number.isFinite(session.payloadBytes)) payloadBytes = session.payloadBytes;
  result = classifyRootClosure(frameReply, docReply, m, start, expired,
    (reason, counts) => fallback(m, reason, {}, counts));
} catch (error) {
  if (error?.code === 'root_payload_cap') { payloadBytes = null; payloadBytesLowerBound = ROOT_PAYLOAD_CAP + 1; }
  const allowed = new Set(['root_acquisition_timeout','root_payload_cap','root_payload_invalid',
    'root_frame_tree_mismatch','root_frame_tree_budget','root_frame_tree_incomplete','root_browser_fence_closed']);
  result = fallback(m, expired() ? 'root_acquisition_timeout'
    : allowed.has(error?.code) ? error.code : 'root_acquisition_failed');
} finally {
  // Cleanup stays inside the cancellable boundary. The parent never awaits
  // worker termination and returns refusal if even detach stalls past budget.
  try { await session?.detach?.(); } catch {}
}
try {
  // CERT9-d-5: 1 MiB (was 64 KiB): the receipt of up to 2,048 author roots (ROOT_PRESENCE_CAPS).
  boundedJSONBytes(result, 1024 * 1024, expired);
} catch {
  result = fallback(m, expired() ? 'root_acquisition_timeout' : 'root_receipt_cap');
}
return { result: JSON.stringify(result), payloadBytes, payloadBytesLowerBound };
}

if (workerData?.reusable === true) {
  // Only code/modules survive a completed request. Each execution owns a new
  // session, descriptor, byte budget, graph, binding and deadline. The host
  // kills this worker on cancellation, so blocked synchronous work cannot
  // delay a later request or carry a partial transaction into one.
  let active = null, highest = 0;
  parentPort.on('message', message => {
    if (message?.kind === 'continue') {
      if (active?.id === message.id && active.resume) {
        const resume = active.resume; active.resume = null; resume(message.continue === true);
      }
      return;
    }
    if (message?.kind !== 'request' || !Number.isSafeInteger(message.id)
      || message.id <= highest || active) throw new Error('root_worker_request_invalid');
    highest = message.id;
    const request = active = { id: message.id, resume: null };
    const checkpoint = () => new Promise(resolve => {
      request.resume = resolve; parentPort.postMessage({ id: request.id, checkpoint: true });
    });
    void execute(message.data, checkpoint).then(result => {
      active = null;
      parentPort.postMessage({ id: request.id, ...result });
    }).catch(() => { throw new Error('root_worker_request_failed'); });
  });
} else {
  const checkpoint = () => new Promise(resolve => {
    parentPort.once('message', message => resolve(message?.continue === true));
    parentPort.postMessage({ checkpoint: true });
  });
  parentPort.postMessage(await execute(workerData, checkpoint));
  parentPort.close();
}
