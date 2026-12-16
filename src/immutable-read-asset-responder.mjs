import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  snapshotBrowserKernelExactRecord,
  snapshotBrowserKernelPlainData,
} from './browser-kernel-plain-snapshot.mjs';

const PATH_BASE = 'http://127.0.0.1';
const MAXIMUM_ASSETS = 128;
const MAXIMUM_BODY_BYTES = 2 * 1024 * 1024;
const sha256 = value => createHash('sha256').update(value).digest('hex');

export class ImmutableReadAssetResponderError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ImmutableReadAssetResponderError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ImmutableReadAssetResponderError(code, message);
}

function options(field) {
  return { fail, code: 'immutable_read_asset_input_invalid', field };
}

function pathname(value) {
  if (typeof value !== 'string' || !value.startsWith('/')
    || Buffer.byteLength(value, 'utf8') > 2048 || /[\u0000-\u0020\u007f\\]/u.test(value)
    || !value.isWellFormed()) {
    fail('immutable_read_asset_path_invalid', 'asset path must be one bounded canonical pathname');
  }
  let parsed;
  try { parsed = new URL(value, PATH_BASE); } catch {
    fail('immutable_read_asset_path_invalid', 'asset pathname is invalid');
  }
  if (parsed.origin !== PATH_BASE || parsed.pathname !== value || parsed.search || parsed.hash) {
    fail('immutable_read_asset_path_invalid', 'asset path cannot carry authority, query, fragment, or normalization');
  }
  return value;
}

/**
 * Application-fixture infrastructure, not compiler input or browser authority.
 * The retained response table consists only of copied strings. Resolving a
 * request cannot invoke an application handler, mutate that table, persist
 * state, or contact a server. Delivered JavaScript is still untrusted code;
 * this says nothing about its behavior in a browser or an arbitrary HTTP host.
 */
export function createImmutableReadAssetResponder(assetsValue) {
  if (arguments.length !== 1) {
    fail('immutable_read_asset_input_invalid', 'one inert asset table is required');
  }
  const assets = snapshotBrowserKernelPlainData(assetsValue, options('assets'));
  if (!Array.isArray(assets) || assets.length < 1 || assets.length > MAXIMUM_ASSETS) {
    fail('immutable_read_asset_budget_invalid', 'asset count is outside the fixed budget');
  }
  const table = new Map();
  const manifest = [];
  let totalBytes = 0;
  for (const value of assets) {
    const asset = snapshotBrowserKernelExactRecord(value, ['path', 'contentType', 'body'], options('asset'));
    const path = pathname(asset.path);
    if (table.has(path)) fail('immutable_read_asset_path_invalid', 'asset paths must be unique');
    if (typeof asset.contentType !== 'string' || asset.contentType.length > 256
      || !/^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+(?:;[\x20-\x7e]+)?$/u.test(asset.contentType)) {
      fail('immutable_read_asset_input_invalid', 'asset content type is invalid');
    }
    if (typeof asset.body !== 'string' || !asset.body.isWellFormed()) {
      fail('immutable_read_asset_input_invalid', 'asset body must be a well-formed inert string');
    }
    const bytes = Buffer.byteLength(asset.body, 'utf8');
    totalBytes += bytes;
    if (totalBytes > MAXIMUM_BODY_BYTES) {
      fail('immutable_read_asset_budget_invalid', 'asset bodies exceed the fixed aggregate budget');
    }
    table.set(path, Object.freeze({ contentType: asset.contentType, body: asset.body, bytes }));
    manifest.push(Object.freeze({ path, contentType: asset.contentType, bytes, sha256: sha256(asset.body) }));
  }
  const assetManifest = Object.freeze(manifest);
  // This commits only the response manifest, not browser or application state.
  const assetManifestSha256 = sha256(`APC-IMMUTABLE-READ-ASSET-MANIFEST-V1\0${canonicalJson(
    [...manifest].sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0),
  )}`);
  return Object.freeze({
    schema: 'apc-immutable-read-asset-responder.v1',
    assetManifest,
    assetManifestSha256,
    candidateOnly: true,
    grantsAuthority: false,
    resolve(requestValue) {
      if (arguments.length !== 1) fail('immutable_read_asset_input_invalid', 'one inert request is required');
      const request = snapshotBrowserKernelExactRecord(requestValue, ['method', 'path'], options('request'));
      if (!['GET', 'HEAD'].includes(request.method)) {
        fail('immutable_read_asset_method_refused', 'the responder supports only GET and HEAD');
      }
      const asset = table.get(pathname(request.path));
      const body = asset?.body ?? 'not found\n';
      return Object.freeze({
        statusCode: asset ? 200 : 404,
        contentType: asset?.contentType ?? 'text/plain; charset=utf-8',
        contentLength: asset?.bytes ?? Buffer.byteLength(body, 'utf8'),
        body: request.method === 'HEAD' ? '' : body,
      });
    },
  });
}
