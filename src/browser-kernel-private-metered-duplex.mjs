import { Socket } from 'node:net';
import { Duplex } from 'node:stream';
import { types } from 'node:util';

import {
  snapshotBrowserKernelExactShallowRecord,
  snapshotBrowserKernelResourceRecord,
} from './browser-kernel-plain-snapshot.mjs';

const ADAPTERS = new WeakSet();

export class BrowserKernelPrivateMeteredDuplexError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateMeteredDuplexError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateMeteredDuplexError(code, message);
}

function closedError() {
  return new BrowserKernelPrivateMeteredDuplexError(
    'browser_kernel_private_metered_duplex_closed', 'metered duplex is closed',
  );
}

function terminalError(code = 'browser_kernel_private_metered_duplex_transport_failed') {
  return new BrowserKernelPrivateMeteredDuplexError(code, 'metered duplex transport failed');
}

function checkedConfiguration(value) {
  const configuration = snapshotBrowserKernelExactShallowRecord(value, [
    'accountEncodedBytes', 'signal', 'socket',
  ], {
    fail,
    code: 'browser_kernel_private_metered_duplex_configuration_invalid',
    field: 'metered duplex configuration',
  });
  if (typeof configuration.accountEncodedBytes !== 'function'
    || types.isProxy(configuration.accountEncodedBytes)
    || types.isProxy(configuration.socket)
    || !(configuration.socket instanceof Socket)
    || types.isProxy(configuration.signal)
    || typeof AbortSignal !== 'function'
    || !(configuration.signal instanceof AbortSignal)) {
    fail('browser_kernel_private_metered_duplex_configuration_invalid',
      'metered duplex requires an owned socket, synchronous accounting, and an abort signal');
  }
  // The dialer constructs the adapter immediately after net.connect(). A
  // genuine Socket may still be connecting; Writable buffers its TLS bytes
  // until connect, so only terminal sockets are invalid here.
  if (configuration.socket.destroyed === true || configuration.socket.writableEnded === true) {
    fail('browser_kernel_private_metered_duplex_configuration_invalid',
      'metered duplex requires a live owned socket');
  }
  const socket = snapshotBrowserKernelResourceRecord(configuration.socket, {
    methods: ['destroy', 'end', 'off', 'on', 'pause', 'resume', 'write'],
  }, {
    fail,
    code: 'browser_kernel_private_metered_duplex_configuration_invalid',
    field: 'metered duplex socket',
  });
  const signal = snapshotBrowserKernelResourceRecord(configuration.signal, {
    methods: ['addEventListener', 'removeEventListener'],
  }, {
    fail,
    code: 'browser_kernel_private_metered_duplex_configuration_invalid',
    field: 'metered duplex abort signal',
  });
  return Object.freeze({
    accountEncodedBytes: Reflect.apply(Function.prototype.bind, configuration.accountEncodedBytes, [undefined]),
    rawSocket: configuration.socket,
    signal: configuration.signal,
    socket,
    signalApi: signal,
  });
}

class MeteredDuplex extends Duplex {
  #account;
  #closed = false;
  #onAbort;
  #onClose;
  #onData;
  #onEnd;
  #onError;
  #pending = new Set();
  #rawSocket;
  #signal;
  #signalApi;
  #socket;
  #socketDestroyIssued = false;
  #socketListenersReleased = false;

  constructor(configuration) {
    super({
      allowHalfOpen: true, autoDestroy: true, emitClose: true,
      readableHighWaterMark: 16 * 1024,
    });
    this.#account = configuration.accountEncodedBytes;
    this.#rawSocket = configuration.rawSocket;
    this.#signal = configuration.signal;
    this.#signalApi = configuration.signalApi;
    this.#socket = configuration.socket;
    this.#onData = chunk => this.#acceptInbound(chunk);
    this.#onEnd = () => {
      if (!this.#closed) this.push(null);
    };
    this.#onError = () => this.#terminate(terminalError());
    this.#onClose = () => {
      this.#releaseSocketListeners();
      if (!this.destroyed) this.destroy();
    };
    this.#onAbort = () => this.#terminate(new BrowserKernelPrivateMeteredDuplexError(
      'browser_kernel_private_metered_duplex_aborted', 'metered duplex was aborted',
    ));
    this.#socket.on('data', this.#onData);
    this.#socket.on('end', this.#onEnd);
    this.#socket.on('error', this.#onError);
    this.#socket.on('close', this.#onClose);
    this.#signalApi.addEventListener('abort', this.#onAbort, { once: true });
    if (this.#signal.aborted) this.#onAbort();
  }

  #charge(count) {
    if (count === 0) return;
    if (this.#closed || this.#signal.aborted) {
      throw new BrowserKernelPrivateMeteredDuplexError(
        'browser_kernel_private_metered_duplex_aborted', 'metered duplex was aborted',
      );
    }
    const result = Reflect.apply(this.#account, undefined, [count]);
    if (result !== undefined) {
      throw new BrowserKernelPrivateMeteredDuplexError(
        'browser_kernel_private_metered_duplex_accounting_invalid',
        'metered duplex accounting must complete synchronously',
      );
    }
    // Accounting may synchronously consume its own policy budget and abort the
    // signal. Recheck before this charged chunk reaches the socket or TLS.
    if (this.#closed || this.#signal.aborted) {
      throw new BrowserKernelPrivateMeteredDuplexError(
        'browser_kernel_private_metered_duplex_aborted', 'metered duplex was aborted',
      );
    }
  }

  #acceptInbound(chunk) {
    if (this.#closed) return;
    if (!Buffer.isBuffer(chunk)) {
      this.#terminate(terminalError('browser_kernel_private_metered_duplex_chunk_invalid'));
      return;
    }
    try {
      this.#charge(chunk.length);
    } catch (error) {
      this.#terminate(error);
      return;
    }
    if (this.push(chunk) === false && !this.#closed) this.#socket.pause();
  }

  #settle(pending, error = null) {
    if (pending.settled) return;
    pending.settled = true;
    this.#pending.delete(pending);
    pending.callback(error);
  }

  #finishPending(error) {
    for (const pending of [...this.#pending]) this.#settle(pending, error);
  }

  #terminate(error) {
    if (!this.destroyed) this.destroy(error);
  }

  #releaseSocketListeners() {
    if (this.#socketListenersReleased) return;
    this.#socketListenersReleased = true;
    this.#socket.off('data', this.#onData);
    this.#socket.off('end', this.#onEnd);
    // Keep the error listener through socket disposal. A reset can be queued
    // after close on some platforms; removing the last listener would turn a
    // terminal transport failure into an unhandled process error.
    this.#socket.off('close', this.#onClose);
  }

  _read() {
    if (!this.#closed) this.#socket.resume();
  }

  _write(chunk, _encoding, callback) {
    const pending = { callback, settled: false };
    this.#pending.add(pending);
    if (this.#closed) {
      this.#settle(pending, closedError());
      return;
    }
    try {
      this.#charge(chunk.length);
      this.#socket.write(chunk, error => {
        this.#settle(pending, error ?? null);
        if (error) this.#terminate(terminalError());
      });
    } catch (error) {
      this.#settle(pending, error);
      this.#terminate(error);
    }
  }

  _final(callback) {
    const pending = { callback, settled: false };
    this.#pending.add(pending);
    if (this.#closed) {
      this.#settle(pending, closedError());
      return;
    }
    try {
      this.#socket.end(error => {
        this.#settle(pending, error ?? null);
        if (error) this.#terminate(terminalError());
      });
    } catch (error) {
      this.#settle(pending, error);
      this.#terminate(error);
    }
  }

  _destroy(error, callback) {
    this.#closed = true;
    this.#signalApi.removeEventListener('abort', this.#onAbort);
    this.#socket.off('data', this.#onData);
    this.#socket.off('end', this.#onEnd);
    this.#finishPending(error ?? closedError());
    if (!this.#socketDestroyIssued) {
      this.#socketDestroyIssued = true;
      try { this.#socket.destroy(error ?? undefined); } catch { /* close still completes wrapper */ }
    }
    callback(error ?? null);
  }
}

/**
 * A private generic Duplex around an already-owned connected net.Socket.
 * It meters the exact encrypted bytes at the socket boundary before a TLS
 * stream can read or write them; it neither connects nor authorizes traffic.
 */
export function createBrowserKernelPrivateMeteredDuplex(configuration) {
  const adapter = new MeteredDuplex(checkedConfiguration(configuration));
  ADAPTERS.add(adapter);
  return adapter;
}

export function isBrowserKernelPrivateMeteredDuplex(value) {
  return ADAPTERS.has(value);
}
