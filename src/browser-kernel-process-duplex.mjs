import { Duplex, finished, isReadable, isWritable } from 'node:stream';

function closedError() {
  return Object.assign(new Error('private process stream closed before completion'), {
    code: 'browser_kernel_process_duplex_closed',
  });
}

/**
 * Own two byte streams as one private process transport. Unlike Duplex.from's
 * writable-pair adapter, completion means the underlying write callback ran,
 * not merely that write() accepted the buffer below its high-water mark. APC
 * may therefore wipe an outbound frame after its callback without corrupting
 * a still-queued write. One private copy per serialized active write also keeps
 * the sink's bytes intact if teardown releases the caller's frame early. That
 * copy is wiped only when the actual sink write callback runs, never on close.
 *
 * The halves remain independent: local finish is never evidence of remote EOF.
 * Destruction requests both endpoint destroys and waits for their close events.
 * This is stream-level closure only: Node process.stdout can emit a synthetic
 * close without closing fd 1. Actual FD/process teardown requires outer proof.
 */
export function createBrowserKernelProcessDuplex({ readable, writable } = {}) {
  if (!isReadable(readable) || !isWritable(writable)
    || readable.readableObjectMode === true || writable.writableObjectMode === true
    || readable.readableEncoding != null) {
    throw new TypeError('private process transport requires open byte streams');
  }

  let pulling = false;
  let readableClosed = false;
  let writableClosed = false;
  let finalRequested = false;
  let activeWrite = null;
  let activeFinal = null;
  let destroyCallback = null;
  let destroyError = null;
  let cleanupReadable;
  let cleanupWritable;

  function completeDestroy() {
    if (!destroyCallback || !readableClosed || !writableClosed) return;
    const callback = destroyCallback;
    destroyCallback = null;
    readable.off('readable', pull);
    cleanupReadable?.();
    cleanupWritable?.();
    callback(destroyError);
  }

  function pull() {
    if (!pulling || stream.destroyed) return;
    try {
      while (pulling && !stream.destroyed) {
        const chunk = readable.read();
        if (chunk === null) return;
        if (!stream.push(chunk)) pulling = false;
      }
    } catch (error) {
      stream.destroy(error);
    }
  }

  const stream = new Duplex({
    allowHalfOpen: true,
    autoDestroy: true,
    read() { pulling = true; pull(); },
    write(chunk, encoding, callback) {
      const sinkBytes = Buffer.from(chunk);
      let sinkCompleted = false;
      let settled = false;
      const settle = error => {
        if (settled) return;
        settled = true;
        activeWrite = null;
        callback(error);
      };
      activeWrite = settle;
      try {
        // The boolean return is only backpressure, never buffer completion.
        // Serial _write callbacks also bound the underlying writable queue.
        writable.write(sinkBytes, encoding, error => {
          if (sinkCompleted) return;
          sinkCompleted = true;
          sinkBytes.fill(0);
          settle(error);
        });
      } catch (error) {
        // A throwing sink may already have retained the copy. Never infer
        // cancellation or wipe it from a throw, error event, or public close.
        settle(error);
      }
    },
    final(callback) {
      finalRequested = true;
      let settled = false;
      const settle = error => {
        if (settled) return;
        settled = true;
        activeFinal = null;
        callback(error);
      };
      activeFinal = settle;
      try { writable.end(settle); } catch (error) { settle(error); }
    },
    destroy(error, callback) {
      destroyError = error;
      destroyCallback = callback;
      pulling = false;
      readable.off('readable', pull);
      // EOS listeners remain installed until both sides settle; errors racing
      // with destroy cannot become unhandled or masquerade as readable EOF.
      readable.destroy();
      if (writable !== readable) writable.destroy();
      completeDestroy();
    },
  });

  cleanupReadable = finished(readable, { readable: true, writable: false }, error => {
    if (!stream.destroyed) {
      if (error) stream.destroy(error);
      else stream.push(null);
    }
    completeDestroy();
  });
  cleanupWritable = finished(writable, { readable: false, writable: true }, error => {
    const failure = error ?? (!finalRequested || stream.destroyed ? closedError() : null);
    if (failure && !stream.destroyed) stream.destroy(failure);
    completeDestroy();
  });
  readable.once('close', () => {
    readableClosed = true;
    completeDestroy();
  });
  writable.once('close', () => {
    writableClosed = true;
    // A public close may be synthetic (notably process.stdout), and a sink may
    // never invoke its outstanding callback. Release only the caller's frame;
    // the private sink copy remains untouched until its actual write callback.
    activeWrite?.(destroyError ?? closedError());
    activeFinal?.(destroyError ?? closedError());
    completeDestroy();
  });
  readable.on('readable', pull);
  return stream;
}
