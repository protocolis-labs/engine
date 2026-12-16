// Private inherited-stream framing, not peer authentication or effect authority.
import { canonicalJson } from './canonical-json.mjs';
const MAX = 128 * 1024;
const BINARY_MAGIC = Buffer.from('APCOTP01');
const isBinary = bytes => bytes.length >= 8 && bytes.subarray(0, 8).equals(BINARY_MAGIC);
const decode = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const failure = () => Object.assign(new Error('private owner process channel failed'), { code: 'browser_kernel_private_owner_channel_failed', state: 'unknown' });

export class BrowserKernelPrivateOwnerProcessChannel {
  #stream; #bytes = Buffer.alloc(0); #queue = []; #pending = null; #closed = false;
  #deliveredBinary = new Set();
  constructor(stream) {
    this.#stream = stream;
    stream.on('data', chunk => {
      try {
        if (this.#closed) return;
        if (this.#bytes.length + chunk.length > MAX + 4) throw failure();
        const prior = this.#bytes;
        this.#bytes = Buffer.concat([prior, chunk]); prior.fill(0);
        while (this.#bytes.length >= 4) {
          const size = this.#bytes.readUInt32BE(0);
          if (size < 2 || size > MAX) throw failure();
          if (this.#bytes.length < size + 4) break;
          const consumed = this.#bytes;
          const body = consumed.subarray(4, size + 4);
          let value;
          if (isBinary(body)) {
            if (size > 512) throw failure();
            value = Buffer.from(body);
          } else {
            const text = decode.decode(body);
            value = JSON.parse(text);
            if (canonicalJson(value) !== text) throw failure();
          }
          this.#bytes = Buffer.from(consumed.subarray(size + 4)); consumed.fill(0);
          if (this.#pending) {
            const pending = this.#pending; this.#pending = null;
            if (Buffer.isBuffer(value)) this.#deliveredBinary.add(value);
            clearTimeout(pending.timer); pending.resolve(value);
          } else {
            if (this.#queue.length !== 0) { if (Buffer.isBuffer(value)) value.fill(0); throw failure(); }
            this.#queue.push(value);
          }
        }
      } catch { this.close(); }
      finally { chunk.fill(0); }
    });
    for (const event of ['error', 'end', 'close']) stream.on(event, () => this.close());
  }
  get closed() { return this.#closed; }
  receive(timeoutMs = 5000) {
    if (this.#closed || this.#pending || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 305000) return Promise.reject(failure());
    // A binary result is a borrow until next receive or close. Both also wipe
    // malformed/unclaimed results whose consumer never got as far as cleanup.
    for (const bytes of this.#deliveredBinary) bytes.fill(0);
    this.#deliveredBinary.clear();
    if (this.#queue.length) {
      const value = this.#queue.shift();
      if (Buffer.isBuffer(value)) this.#deliveredBinary.add(value);
      return Promise.resolve(value);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => this.close(), timeoutMs);
      this.#pending = { resolve, reject, timer };
    });
  }
  async send(value) {
    if (this.#closed) throw failure();
    const text = canonicalJson(value), size = Buffer.byteLength(text);
    if (size < 2 || size > MAX) throw failure();
    const frame = Buffer.alloc(4 + size); frame.writeUInt32BE(size); frame.write(text, 4, 'utf8');
    return this.#writeFrame(frame);
  }
  async sendBinary(bytes) {
    if (this.#closed || !Buffer.isBuffer(bytes) || bytes.length > 512 || !isBinary(bytes)) throw failure();
    const frame = Buffer.alloc(4 + bytes.length); frame.writeUInt32BE(bytes.length); bytes.copy(frame, 4);
    return this.#writeFrame(frame);
  }
  async #writeFrame(frame) {
    let timer;
    try {
      await new Promise((resolve, reject) => {
        timer = setTimeout(() => { this.close(); reject(failure()); }, 5000);
        try {
          this.#stream.write(frame, error => {
            if (error) { this.close(); reject(failure()); } else resolve();
          });
        } catch { this.close(); reject(failure()); }
      });
    } finally { clearTimeout(timer); frame.fill(0); }
  }
  close() {
    if (this.#closed) return;
    this.#closed = true; this.#bytes.fill(0); this.#bytes = Buffer.alloc(0);
    for (const value of this.#queue) if (Buffer.isBuffer(value)) value.fill(0);
    this.#queue.length = 0;
    for (const bytes of this.#deliveredBinary) bytes.fill(0);
    this.#deliveredBinary.clear();
    if (this.#pending) { clearTimeout(this.#pending.timer); this.#pending.reject(failure()); this.#pending = null; }
    this.#stream.destroy();
  }
}
