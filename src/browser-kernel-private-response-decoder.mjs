import {
  createBrotliDecompress,
  createGunzip,
  createInflate,
} from 'node:zlib';
import { Readable, Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { types } from 'node:util';

import { snapshotBrowserKernelExactShallowRecord } from './browser-kernel-plain-snapshot.mjs';

const MAX_BUFFER_BYTES = 16 * 1024 * 1024;
const CHUNK_SIZE = 16 * 1024;

export class BrowserKernelPrivateResponseDecoderError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelPrivateResponseDecoderError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelPrivateResponseDecoderError(code, message);
}

function checkedConfiguration(value) {
  const configuration = snapshotBrowserKernelExactShallowRecord(value, [
    'accountDecodedBytes', 'accountEncodedBytes', 'encoding', 'input',
    'maxDecodedBytes', 'maxEncodedBytes', 'signal',
  ], {
    fail,
    code: 'browser_kernel_private_response_decoder_configuration_invalid',
    field: 'private response decoder configuration',
  });
  if (types.isProxy(configuration.input) || !(configuration.input instanceof Readable)
    || typeof configuration.encoding !== 'string'
    || !['gzip', 'deflate', 'br'].includes(configuration.encoding)
    || !Number.isSafeInteger(configuration.maxEncodedBytes)
    || !Number.isSafeInteger(configuration.maxDecodedBytes)
    || configuration.maxEncodedBytes < 0 || configuration.maxDecodedBytes < 0
    || configuration.maxEncodedBytes > MAX_BUFFER_BYTES
    || configuration.maxDecodedBytes > MAX_BUFFER_BYTES
    || typeof configuration.accountEncodedBytes !== 'function'
    || types.isProxy(configuration.accountEncodedBytes)
    || typeof configuration.accountDecodedBytes !== 'function'
    || types.isProxy(configuration.accountDecodedBytes)
    || types.isProxy(configuration.signal)
    || typeof AbortSignal !== 'function' || !(configuration.signal instanceof AbortSignal)) {
    fail('browser_kernel_private_response_decoder_configuration_invalid',
      'private response decoder configuration is invalid');
  }
  return Object.freeze({
    ...configuration,
    accountEncodedBytes: Reflect.apply(Function.prototype.bind, configuration.accountEncodedBytes, [undefined]),
    accountDecodedBytes: Reflect.apply(Function.prototype.bind, configuration.accountDecodedBytes, [undefined]),
  });
}

function decoderFor(encoding) {
  const options = Object.freeze({ chunkSize: CHUNK_SIZE });
  if (encoding === 'gzip') return createGunzip(options);
  if (encoding === 'deflate') return createInflate(options);
  return createBrotliDecompress(options);
}

function callbackAccounting(callback, count, signal) {
  if (count === 0) return;
  if (signal.aborted) {
    fail('browser_kernel_private_response_decoder_aborted', 'private response decoding was aborted');
  }
  const result = Reflect.apply(callback, undefined, [count]);
  if (result !== undefined) {
    fail('browser_kernel_private_response_decoder_accounting_invalid',
      'private response byte accounting must complete synchronously');
  }
  if (signal.aborted) {
    fail('browser_kernel_private_response_decoder_aborted', 'private response decoding was aborted');
  }
}

function inputChunk(value) {
  if (!Buffer.isBuffer(value)) {
    fail('browser_kernel_private_response_decoder_input_invalid',
      'private response decoder accepts only Buffer chunks');
  }
  return value;
}

/**
 * Decodes exactly one supported HTTP content-coding from an already-owned
 * finite response stream. Raw encoded and canonical decoded accounting stay
 * caller-owned; no network, request, or policy authority is created here.
 */
export async function decodeBrowserKernelPrivateResponse(value) {
  const configuration = checkedConfiguration(value);
  if (configuration.signal.aborted) {
    fail('browser_kernel_private_response_decoder_aborted', 'private response decoding was aborted');
  }
  const staged = [];
  let encodedBytes = 0;
  let decodedBytes = 0;
  const meter = new Transform({
    // Do not silently turn string chunks into Buffers: signed encoded-byte
    // accounting is defined only over the source's actual Buffer chunks.
    decodeStrings: false,
    transform(chunk, _encoding, callback) {
      try {
        const data = inputChunk(chunk);
        if (encodedBytes + data.length > configuration.maxEncodedBytes) {
          fail('browser_kernel_private_response_decoder_encoded_limit',
            'private response encoded byte limit was exceeded');
        }
        callbackAccounting(configuration.accountEncodedBytes, data.length, configuration.signal);
        encodedBytes += data.length;
        callback(null, data);
      } catch (error) { callback(error); }
    },
  });
  const decoder = decoderFor(configuration.encoding);
  const collector = new Writable({
    decodeStrings: false,
    write(chunk, _encoding, callback) {
      try {
        const data = inputChunk(chunk);
        if (decodedBytes + data.length > configuration.maxDecodedBytes) {
          fail('browser_kernel_private_response_decoder_decoded_limit',
            'private response decoded byte limit was exceeded');
        }
        callbackAccounting(configuration.accountDecodedBytes, data.length, configuration.signal);
        const copy = Buffer.from(data);
        staged.push(copy);
        decodedBytes += copy.length;
        callback();
      } catch (error) { callback(error); }
    },
  });
  try {
    // pipeline waits for the input, meter, codec, and collector teardown. The
    // caller's AbortSignal destroys all stages rather than resolving early.
    await pipeline(configuration.input, meter, decoder, collector, { signal: configuration.signal });
    if (configuration.signal.aborted) {
      fail('browser_kernel_private_response_decoder_aborted', 'private response decoding was aborted');
    }
    // Brotli can otherwise accept ignored trailing bytes; inflate can stop at
    // a first member. The codec must account for every metered input byte.
    if (!Number.isSafeInteger(decoder.bytesWritten) || decoder.bytesWritten !== encodedBytes) {
      fail('browser_kernel_private_response_decoder_trailing_data',
        'private response content coding did not consume its full input');
    }
    const output = Buffer.concat(staged, decodedBytes);
    for (const chunk of staged) chunk.fill(0);
    staged.length = 0;
    return output;
  } catch (error) {
    for (const chunk of staged) chunk.fill(0);
    staged.length = 0;
    if (configuration.signal.aborted && !(error instanceof BrowserKernelPrivateResponseDecoderError)) {
      fail('browser_kernel_private_response_decoder_aborted', 'private response decoding was aborted');
    }
    throw error;
  }
}
