// Private outer broker carrier over one ALREADY OWNED connected native Socket. This
// never dials, listens, authenticates a peer, admits an operation, or retries.
// It is deliberately separate from the inner worker/reverse-channel mux.
import { Socket } from 'node:net';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';
import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';

const MAGIC = Buffer.from('APCBRG01');
const HEADER = 50, REQUEST = 1, RESPONSE = 2, MAX_REQUESTS = 4096;
const KINDS = Object.freeze({
  activate: Object.freeze({ code: 1, request: 224 * 1024, response: 4096, timeout: 8000 }),
  control: Object.freeze({ code: 2, request: 1024 * 1024, response: 1024 * 1024, timeout: 180000 }),
  factor: Object.freeze({ code: 3, request: 512, response: 384, timeout: 5000 }),
  close: Object.freeze({ code: 4, request: 4096, response: 4096, timeout: 5000 }),
});
const NAMES = new Map(Object.entries(KINDS).map(([name, value]) => [value.code, name]));
const fail = suffix => Object.assign(new Error('private broker stream failed'), {
  code: `browser_kernel_private_broker_stream_${suffix}`, state: 'unknown', automaticRedispatch: false,
});
const invalid = () => { throw fail('invalid'); };
const snapshot = (value, keys) => snapshotBrowserKernelExactShallowRecord(value, keys, {
  fail: invalid, code: 'browser_kernel_private_broker_stream_invalid', field: 'private broker stream',
});
const byteLength = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
function plainBuffer(value, maximum) {
  if (types.isProxy(value) || !Buffer.isBuffer(value) || Object.getPrototypeOf(value) !== Buffer.prototype) invalid();
  const size = Reflect.apply(byteLength, value, []);
  if (size < 1 || size > maximum) invalid();
  // Do not invoke an added length getter, coercion hook, or overridden copy.
  const keys = Reflect.ownKeys(value);
  if (keys.length !== size || keys.some((key, index) => key !== String(index))) invalid();
  return size;
}

export class BrowserKernelPrivateBrokerStream {
  #stream; #role; #binding; #handler; #sequence = 0; #active = null;
  #header = Buffer.alloc(HEADER); #headerUsed = 0; #body = null; #bodyUsed = 0; #incoming = null;
  #partialTimer = null; #lifeTimer; #stopped = false; #delivered = null;
  #closed; #resolveClosed; #transportClosed; #resolveTransportClosed; #finishTimer = null;
  #work = new Set(); #writes = new Set(); #queued = null; #frameBegan = 0;

  constructor(value) {
    const input = snapshot(value, ['stream', 'role', 'bindingSha256', 'handler']);
    if (types.isProxy(input.stream) || !(input.stream instanceof Socket)
      || Object.getPrototypeOf(input.stream) !== Socket.prototype
      || !['client', 'server'].includes(input.role)
      || typeof input.bindingSha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(input.bindingSha256)
      || (input.role === 'client' ? input.handler !== null
        : typeof input.handler !== 'function' || types.isProxy(input.handler))) invalid();
    const stream = input.stream;
    if (stream.destroyed || stream.readableEnded || stream.writableEnded || stream.connecting || stream.pending
      || stream.readyState !== 'open'
      || stream.readableObjectMode || stream.writableObjectMode
      || stream.readableEncoding !== null || stream.listenerCount('data') !== 0
      || stream.listenerCount('readable') !== 0) invalid();
    this.#stream = stream; this.#role = input.role; this.#handler = input.handler;
    this.#binding = Buffer.from(input.bindingSha256, 'hex');
    this.#closed = new Promise(resolve => { this.#resolveClosed = resolve; });
    this.#transportClosed = new Promise(resolve => { this.#resolveTransportClosed = resolve; });
    this.#lifeTimer = setTimeout(() => this.#stop('lifetime'), 305000); this.#lifeTimer.unref();
    stream.on('data', chunk => this.#accept(chunk));
    stream.on('error', () => this.#stop('transport'));
    stream.once('end', () => this.#stop('eof'));
    stream.once('close', () => {
      clearTimeout(this.#finishTimer); this.#resolveTransportClosed(); this.#stop('transport');
    });
    stream.resume();
  }

  // A transport closure is NEVER an owner/process/operation settlement receipt.
  get closed() { return this.#closed; }
  get stopped() { return this.#stopped; }
  stop() { this.#stop('closed'); }
  async drain() {
    // Recovery owners must retain this real work; stop does not pretend an
    // in-flight handler was cancelled. No new dispatch is possible after stop.
    if (!this.#stopped) throw fail('still_open');
    await Promise.allSettled([...this.#work]);
    await Promise.allSettled([...this.#writes]);
    await this.#transportClosed;
  }

  request(value) {
    let input, kind, size;
    try {
      input = snapshot(value, ['kind', 'bytes', 'timeoutMs']);
      kind = typeof input.kind === 'string' && Object.hasOwn(KINDS, input.kind) ? KINDS[input.kind] : null;
      if (!kind || !Number.isSafeInteger(input.timeoutMs) || input.timeoutMs < 1 || input.timeoutMs > kind.timeout) invalid();
      size = plainBuffer(input.bytes, kind.request);
      if (this.#role !== 'client' || this.#stopped || this.#active || this.#sequence >= MAX_REQUESTS
        || (this.#sequence === 0 ? input.kind !== 'activate' : input.kind === 'activate')) throw fail('admission');
    } catch (error) { return Promise.reject(error); }
    this.#delivered?.fill(0); this.#delivered = null;
    const sequence = ++this.#sequence;
    return new Promise((resolve, reject) => {
      this.#active = { kind: input.kind, sequence, resolve, reject,
        timer: setTimeout(() => this.#stop('deadline'), input.timeoutMs) };
      const frame = this.#frame(REQUEST, input.kind, sequence, input.bytes, size);
      void this.#write(frame).catch(() => this.#stop('transport'));
    });
  }

  #frame(type, kind, sequence, bytes, size) {
    const frame = Buffer.alloc(HEADER + size);
    MAGIC.copy(frame); frame[8] = type; frame[9] = KINDS[kind].code;
    frame.writeUInt32BE(sequence, 10); this.#binding.copy(frame, 14);
    frame.writeUInt32BE(size, 46);
    Buffer.prototype.copy.call(bytes, frame, HEADER);
    return frame;
  }

  #write(frame) {
    let timer;
    const pending = new Promise((resolve, reject) => {
      // Keep bytes alive until the actual write callback, even after timeout or
      // destroy. Wiping earlier could alter a still-queued native write.
      timer = setTimeout(() => this.#stop('write_deadline'), 5000);
      try { this.#stream.write(frame, error => {
        clearTimeout(timer); frame.fill(0);
        if (error) reject(fail('transport')); else resolve();
      }); } catch {
        clearTimeout(timer); frame.fill(0); reject(fail('transport'));
      }
    });
    this.#writes.add(pending);
    void pending.then(() => this.#writes.delete(pending), () => this.#writes.delete(pending));
    return pending;
  }

  #accept(chunk) {
    try {
      if (!Buffer.isBuffer(chunk)) throw fail('frame');
      if (this.#stopped) return;
      if (chunk.length === 0) throw fail('frame');
      let offset = 0;
      while (offset < chunk.length) {
        if (this.#role === 'server' && (this.#queued || this.#active && !this.#active.responding)
          || this.#role === 'client' && !this.#active) throw fail('frame');
        if (this.#headerUsed === 0 && this.#partialTimer === null) {
          this.#frameBegan = performance.now();
          // One absolute assembly deadline: progress never extends it.
          this.#partialTimer = setTimeout(() => this.#stop('frame_deadline'), 5000);
        }
        if (this.#headerUsed < HEADER) {
          const size = Math.min(HEADER - this.#headerUsed, chunk.length - offset);
          chunk.copy(this.#header, this.#headerUsed, offset, offset + size);
          offset += size; this.#headerUsed += size;
          if (this.#headerUsed !== HEADER) continue;
          this.#admitHeader();
        }
        const size = Math.min(this.#body.length - this.#bodyUsed, chunk.length - offset);
        chunk.copy(this.#body, this.#bodyUsed, offset, offset + size);
        offset += size; this.#bodyUsed += size;
        if (this.#bodyUsed === this.#body.length) {
          const body = this.#body, incoming = this.#incoming;
          this.#body = null; this.#bodyUsed = 0; this.#incoming = null;
          this.#header.fill(0); this.#headerUsed = 0;
          clearTimeout(this.#partialTimer); this.#partialTimer = null;
          this.#complete(incoming, body);
        }
      }
    } catch { this.#stop('frame'); }
    finally { if (Buffer.isBuffer(chunk)) chunk.fill(0); }
  }

  #admitHeader() {
    const header = this.#header, kind = NAMES.get(header[9]);
    const sequence = header.readUInt32BE(10), size = header.readUInt32BE(46);
    const request = this.#role === 'server';
    if (!header.subarray(0, 8).equals(MAGIC) || header[8] !== (request ? REQUEST : RESPONSE)
      || !kind || !header.subarray(14, 46).equals(this.#binding) || size < 1
      || size > KINDS[kind][request ? 'request' : 'response']) throw fail('frame');
    if (request) {
      if (sequence !== this.#sequence + 1 || sequence > MAX_REQUESTS
        || (sequence === 1 ? kind !== 'activate' : kind === 'activate')) throw fail('sequence');
    } else if (sequence !== this.#active.sequence || kind !== this.#active.kind) throw fail('sequence');
    this.#incoming = { kind, sequence, began: this.#frameBegan };
    this.#body = Buffer.alloc(size);
  }

  #complete(incoming, body) {
    if (this.#role === 'client') {
      const active = this.#active; this.#active = null; clearTimeout(active.timer);
      // Result is borrowed until next request/stop; consume synchronously or
      // copy under the next custody owner's rules. Caller input is never wiped.
      // Closing response transfers ownership to the caller: no later call can
      // release a borrow after automatic transport teardown.
      this.#delivered = incoming.kind === 'close' ? null : body; active.resolve(body);
      if (incoming.kind === 'close') this.#stop('close_response');
      return;
    }
    if (this.#active) {
      // The peer may receive a complete response before its native write
      // callback runs here. Accept exactly one next frame, but do not dispatch
      // its handler until the previous write/work has actually settled.
      this.#queued = { incoming, body }; return;
    }
    this.#sequence = incoming.sequence;
    const cancellation = new AbortController();
    const remaining = KINDS[incoming.kind].timeout - (performance.now() - incoming.began);
    if (remaining <= 0 || this.#stopped) { body.fill(0); this.#stop('deadline'); return; }
    this.#active = { ...incoming, cancellation, body,
      responding: false, timer: setTimeout(() => this.#stop('deadline'), Math.max(1, remaining)) };
    const active = this.#active;
    // The handler receives a borrowed request and returns an owned response;
    // both are wiped, including late completion after transport loss.
    const work = (async () => {
      let result;
      try {
        result = await this.#handler(incoming.kind, body, cancellation.signal);
        const size = plainBuffer(result, KINDS[incoming.kind].response);
        if (this.#stopped) return;
        active.responding = incoming.kind !== 'close';
        await this.#write(this.#frame(RESPONSE, incoming.kind, incoming.sequence, result, size));
        if (incoming.kind === 'close') this.#stop('close_response');
      } catch { this.#stop('handler'); }
      finally {
        body.fill(0); if (Buffer.isBuffer(result) && !types.isProxy(result)) Buffer.prototype.fill.call(result, 0);
        clearTimeout(active.timer);
        if (this.#active === active) this.#active = null;
        if (this.#queued && !this.#stopped) {
          const queued = this.#queued; this.#queued = null;
          this.#complete(queued.incoming, queued.body);
        }
      }
    })();
    this.#work.add(work);
    void work.then(() => this.#work.delete(work), () => this.#work.delete(work));
  }

  #stop(suffix) {
    this.#delivered?.fill(0); this.#delivered = null;
    if (this.#stopped) return;
    this.#stopped = true;
    clearTimeout(this.#lifeTimer); clearTimeout(this.#partialTimer);
    this.#header.fill(0); this.#body?.fill(0); this.#body = null;
    this.#queued?.body.fill(0); this.#queued = null;
    if (this.#active) {
      clearTimeout(this.#active.timer);
      this.#active.cancellation?.abort(); this.#active.body?.fill(0);
      this.#active.reject?.(fail(suffix));
    }
    this.#resolveClosed(Object.freeze({ state: 'unknown', automaticRedispatch: false,
      code: `browser_kernel_private_broker_stream_${suffix}`, ownerSettled: false }));
    if (suffix === 'close_response') {
      // A complete close exchange permits byte-level half-close, not a claim
      // about the owner. Let the native relay drain both directions. Forced
      // destruction before the peer's EOF would create transport ambiguity.
      this.#finishTimer = setTimeout(() => this.#stream.destroy(), 1000);
      this.#stream.end();
    } else this.#stream.destroy();
  }
}
