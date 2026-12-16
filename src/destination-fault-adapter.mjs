import { createHash } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import net, { isIP } from 'node:net';
import tls from 'node:tls';

import { Agent } from 'undici';

import { canonicalJson } from './canonical-json.mjs';

const LOOPBACK_ADDRESSES = new Set(['127.0.0.1', '::1']);
const MAX_CONNECT_TIMEOUT_MS = 10_000;

const sha256 = value => createHash('sha256').update(value).digest('hex');

export class DestinationFaultError extends Error {
  constructor(code, message, { ambiguous = false, faultWitness = null } = {}) {
    super(message);
    this.name = 'DestinationFaultError';
    this.code = code;
    this.ambiguous = ambiguous;
    if (faultWitness) this.faultWitness = faultWitness;
  }
}

function canonicalOrigin(value, targetClass) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new DestinationFaultError('destination_fault_origin_invalid', 'fault target origin is invalid');
  }
  const loopback = LOOPBACK_ADDRESSES.has(url.hostname.replace(/^\[|\]$/gu, ''));
  const protocolAllowed = url.protocol === 'https:'
    || (targetClass === 'numeric_loopback_conformance' && loopback && url.protocol === 'http:');
  if (!protocolAllowed || url.origin !== value || url.username || url.password || url.hash) {
    throw new DestinationFaultError(
      'destination_fault_origin_invalid',
      'fault target must be one canonical HTTPS origin or explicit numeric-loopback conformance origin',
    );
  }
  return url;
}

export function validateDestinationTransportWitness(input) {
  let value;
  try {
    value = JSON.parse(canonicalJson(input));
  } catch (error) {
    throw new DestinationFaultError(
      'destination_transport_witness_invalid',
      `destination transport witness is not canonical JSON: ${error.message}`,
    );
  }
  const expectedKeys = [
    'allResolvedAddressesAllowed', 'directConnections', 'faultConnections',
    'faultMechanism', 'resolutionSetSha256', 'schema', 'selectedAddressSha256',
    'targetClass', 'targetOrigin',
  ];
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || canonicalJson(Object.keys(value).sort()) !== canonicalJson(expectedKeys.sort())
    || value.schema !== 'apc-destination-transport-witness.v1'
    || !['numeric_loopback_conformance', 'public_https'].includes(value.targetClass)
    || !/^[a-f0-9]{64}$/u.test(value.selectedAddressSha256 ?? '')
    || !/^[a-f0-9]{64}$/u.test(value.resolutionSetSha256 ?? '')
    || value.allResolvedAddressesAllowed !== true
    || value.directConnections !== 2 || value.faultConnections !== 1
    || value.faultMechanism !== 'downstream_reset_on_first_response_bytes') {
    throw new DestinationFaultError(
      'destination_transport_witness_invalid',
      'destination transport witness has an invalid fixed shape or policy',
    );
  }
  canonicalOrigin(value.targetOrigin, value.targetClass);
  return value;
}

export function destinationTransportWitnessSha256(input) {
  return sha256(canonicalJson(validateDestinationTransportWitness(input)));
}

function isPublicIpv4(address) {
  const octets = address.split('.').map(Number);
  if (octets.length !== 4 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return false;
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function isPublicIpv6(address) {
  const normalized = address.toLowerCase().split('%')[0];
  if (normalized.startsWith('::ffff:')) return isPublicIpv4(normalized.slice('::ffff:'.length));
  const firstHextet = Number.parseInt(normalized.split(':', 1)[0], 16);
  return Number.isInteger(firstHextet)
    && firstHextet >= 0x2000
    && firstHextet <= 0x3fff
    && !normalized.startsWith('2001:db8:');
}

function addressAllowed(record, targetClass) {
  if (targetClass === 'numeric_loopback_conformance') return LOOPBACK_ADDRESSES.has(record.address);
  if (record.family === 4) return isPublicIpv4(record.address);
  if (record.family === 6) return isPublicIpv6(record.address);
  return false;
}

async function resolvePinnedAddress(target, targetClass, lookup) {
  const hostname = target.hostname.replace(/^\[|\]$/gu, '');
  const family = isIP(hostname);
  let records;
  if (family) records = [{ address: hostname, family }];
  else {
    try {
      records = await lookup(hostname, { all: true, verbatim: true });
    } catch (error) {
      throw new DestinationFaultError(
        'destination_fault_dns_failed',
        `fault target DNS resolution failed: ${error.code ?? 'lookup_failed'}`,
      );
    }
  }
  if (!Array.isArray(records) || records.length === 0 || records.some(record => !addressAllowed(record, targetClass))) {
    throw new DestinationFaultError(
      'destination_fault_address_refused',
      'fault target resolution left the declared public or loopback address class',
    );
  }
  const normalized = [...records].sort((left, right) => (
    left.family - right.family || left.address.localeCompare(right.address)
  ));
  return { record: normalized[0], records: normalized };
}

function resetSocket(socket) {
  if (!socket || socket.destroyed) return;
  if (typeof socket.resetAndDestroy === 'function') socket.resetAndDestroy();
  else socket.destroy();
}

class OneShotResetRelay {
  constructor({ address, port, connectTimeoutMs }) {
    this.address = address;
    this.port = port;
    this.connectTimeoutMs = connectTimeoutMs;
    this.server = null;
    this.client = null;
    this.upstream = null;
    this.listenPort = null;
    this.connectionAccepted = false;
    this.armed = false;
    this.armPoint = null;
    this.clientBytesAtArm = null;
    this.resetTriggered = false;
    this.clientBytesForwarded = 0;
    this.downstreamBytesObserved = 0;
    this.closed = false;
  }

  async listen() {
    this.server = net.createServer({ pauseOnConnect: true }, client => this.#accept(client));
    this.server.on('error', () => {});
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen({ host: '127.0.0.1', port: 0, exclusive: true }, resolve);
    });
    const address = this.server.address();
    if (!address || typeof address === 'string' || address.address !== '127.0.0.1') {
      await this.close();
      throw new DestinationFaultError('destination_fault_relay_invalid', 'fault relay did not bind an exact numeric-loopback socket');
    }
    this.listenPort = address.port;
    return this;
  }

  #accept(client) {
    if (this.connectionAccepted || this.closed) {
      resetSocket(client);
      return;
    }
    this.connectionAccepted = true;
    this.client = client;
    const upstream = net.createConnection({ host: this.address, port: this.port });
    this.upstream = upstream;
    upstream.setTimeout(this.connectTimeoutMs, () => resetSocket(upstream));
    client.on('data', chunk => {
      this.clientBytesForwarded += chunk.length;
      if (!upstream.destroyed && !upstream.write(chunk)) client.pause();
    });
    upstream.on('drain', () => client.resume());
    upstream.on('data', chunk => {
      if (this.armed && this.clientBytesForwarded > this.clientBytesAtArm) {
        this.downstreamBytesObserved += chunk.length;
        this.resetTriggered = true;
        resetSocket(client);
        resetSocket(upstream);
        return;
      }
      if (!client.destroyed && !client.write(chunk)) upstream.pause();
    });
    client.on('drain', () => upstream.resume());
    client.on('end', () => upstream.end());
    upstream.on('end', () => client.end());
    client.on('error', () => resetSocket(upstream));
    upstream.on('error', () => resetSocket(client));
    client.resume();
  }

  arm(point) {
    if (this.closed || this.armed || !['before_cleartext_request', 'after_tls_handshake'].includes(point)) {
      throw new DestinationFaultError('destination_fault_arm_invalid', 'one-shot fault relay cannot be armed in this state');
    }
    this.armed = true;
    this.armPoint = point;
    this.clientBytesAtArm = this.clientBytesForwarded;
  }

  witness({ targetOrigin, resolvedAddressSha256 }) {
    return {
      schema: 'apc-destination-fault-witness.v1',
      targetOrigin,
      resolvedAddressSha256,
      mechanism: 'downstream_reset_on_first_response_bytes',
      relayBoundToNumericLoopback: true,
      oneConnectionAccepted: this.connectionAccepted,
      armPoint: this.armPoint,
      clientBytesForwarded: this.clientBytesForwarded,
      postArmClientBytesForwarded: this.clientBytesAtArm === null
        ? 0
        : Math.max(0, this.clientBytesForwarded - this.clientBytesAtArm),
      downstreamBytesObserved: this.downstreamBytesObserved,
      resetTriggered: this.resetTriggered,
      automaticRedispatch: false,
    };
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    resetSocket(this.client);
    resetSocket(this.upstream);
    if (this.server) await new Promise(resolve => this.server.close(() => resolve()));
  }
}

function exactTarget(options, target) {
  const hostname = String(options.hostname ?? '').replace(/^\[|\]$/gu, '').toLowerCase();
  const expectedHostname = target.hostname.replace(/^\[|\]$/gu, '').toLowerCase();
  const port = Number(options.port || (options.protocol === 'https:' ? 443 : 80));
  const expectedPort = Number(target.port || (target.protocol === 'https:' ? 443 : 80));
  return hostname === expectedHostname && options.protocol === target.protocol && port === expectedPort;
}

function relayConnector(relay, target, connectTimeoutMs) {
  return (options, callback) => {
    if (!exactTarget(options, target)) {
      callback(new DestinationFaultError('destination_fault_connector_escape', 'fault connector attempted a different destination'), null);
      return;
    }
    let settled = false;
    const finish = (error, socket) => {
      if (settled) return;
      settled = true;
      callback(error, socket);
    };
    let socket;
    if (target.protocol === 'https:') {
      socket = tls.connect({
        host: '127.0.0.1',
        port: relay.listenPort,
        servername: target.hostname,
        rejectUnauthorized: true,
        ALPNProtocols: ['http/1.1'],
        timeout: connectTimeoutMs,
      });
      socket.once('secureConnect', () => {
        relay.arm('after_tls_handshake');
        finish(null, socket);
      });
    } else {
      socket = net.createConnection({ host: '127.0.0.1', port: relay.listenPort });
      socket.once('connect', () => {
        relay.arm('before_cleartext_request');
        finish(null, socket);
      });
    }
    socket.once('timeout', () => finish(Object.assign(new Error('fault relay connection timed out'), { code: 'APC_FAULT_CONNECT_TIMEOUT' }), null));
    socket.once('error', error => finish(error, null));
  };
}

function pinnedLookup(target, record) {
  const expectedHostname = target.hostname.replace(/^\[|\]$/gu, '').toLowerCase();
  return (hostname, options, callback) => {
    if (String(hostname).replace(/^\[|\]$/gu, '').toLowerCase() !== expectedHostname) {
      callback(Object.assign(new Error('destination pin hostname mismatch'), { code: 'APC_DESTINATION_PIN_MISMATCH' }));
      return;
    }
    const family = typeof options === 'number' ? options : Number(options?.family ?? 0);
    if (family !== 0 && family !== record.family) {
      callback(Object.assign(new Error('destination pin family mismatch'), { code: 'APC_DESTINATION_PIN_FAMILY_MISMATCH' }));
      return;
    }
    if (typeof options === 'object' && options?.all) callback(null, [{ ...record }]);
    else callback(null, record.address, record.family);
  };
}

export class DestinationPinnedFaultAdapter {
  static async create({
    targetOrigin,
    targetClass = 'public_https',
    connectTimeoutMs = 3_000,
    lookup = dnsLookup,
  } = {}) {
    if (!['public_https', 'numeric_loopback_conformance'].includes(targetClass)) {
      throw new DestinationFaultError('destination_fault_target_class_invalid', 'fault target class is invalid');
    }
    if (!Number.isInteger(connectTimeoutMs) || connectTimeoutMs < 100 || connectTimeoutMs > MAX_CONNECT_TIMEOUT_MS) {
      throw new DestinationFaultError('destination_fault_budget_invalid', 'fault connect timeout must be 100-10000 ms');
    }
    const target = canonicalOrigin(targetOrigin, targetClass);
    const { record, records } = await resolvePinnedAddress(target, targetClass, lookup);
    return new DestinationPinnedFaultAdapter({ target, targetClass, record, records, connectTimeoutMs });
  }

  constructor({ target, targetClass, record, records, connectTimeoutMs }) {
    this.target = target;
    this.targetOrigin = target.origin;
    this.targetClass = targetClass;
    this.record = record;
    this.records = records;
    this.connectTimeoutMs = connectTimeoutMs;
    this.directDispatcher = new Agent({
      connect: { timeout: connectTimeoutMs, lookup: pinnedLookup(target, record) },
      connections: 2,
      pipelining: 1,
      maxHeaderSize: 32 * 1024,
    });
    this.used = false;
    this.closed = false;
  }

  transportWitness() {
    const resolution = this.records.map(record => `${record.family}:${record.address}`);
    return {
      schema: 'apc-destination-transport-witness.v1',
      targetOrigin: this.targetOrigin,
      targetClass: this.targetClass,
      selectedAddressSha256: sha256(`${this.record.family}:${this.record.address}`),
      resolutionSetSha256: sha256(JSON.stringify(resolution)),
      allResolvedAddressesAllowed: true,
      directConnections: 2,
      faultConnections: 1,
      faultMechanism: 'downstream_reset_on_first_response_bytes',
    };
  }

  async dispatchDirect(session, {
    method,
    url,
    headers = {},
    body = null,
    bodyLimit,
    credentialsMode = 'same-origin',
  } = {}) {
    if (this.closed) throw new DestinationFaultError('destination_fault_closed', 'destination transport is closed');
    if (!session || typeof session.requestOnce !== 'function') {
      throw new DestinationFaultError('destination_fault_session_invalid', 'destination transport requires a coordinator-owned HTTP session');
    }
    const destination = new URL(url);
    if (destination.origin !== this.targetOrigin || destination.username || destination.password || destination.hash
      || !/^[A-Z]+$/u.test(method ?? '')) {
      throw new DestinationFaultError('destination_fault_request_refused', 'destination transport accepts only exact-origin requests');
    }
    return session.requestOnce(method, destination.href, {
      rawBody: body,
      headers,
      bodyLimit,
      dispatcherOverride: this.directDispatcher,
      credentialsMode,
    });
  }

  async dispatchDirectWithApplicationSecurityCookieLease(session, {
    lease,
    method,
    url,
    headers = {},
    body = null,
    requestDigest,
    bodyLimit,
    credentialsMode = 'same-origin',
  } = {}) {
    if (this.closed) {
      throw new DestinationFaultError(
        'destination_fault_closed',
        'destination transport is closed',
      );
    }
    if (!session
      || typeof session.requestWithApplicationSecurityCookieLease !== 'function') {
      throw new DestinationFaultError(
        'destination_fault_session_invalid',
        'destination transport requires a lease-aware coordinator HTTP session',
      );
    }
    const destination = new URL(url);
    if (destination.origin !== this.targetOrigin || destination.username
      || destination.password || destination.hash
      || !/^[A-Z]+$/u.test(method ?? '')) {
      throw new DestinationFaultError(
        'destination_fault_request_refused',
        'destination transport accepts only exact-origin leased requests',
      );
    }
    return session.requestWithApplicationSecurityCookieLease(lease, {
      method,
      input: destination.href,
      headers,
      rawBody: body,
      requestDigest,
      bodyLimit,
      dispatcherOverride: this.directDispatcher,
      credentialsMode,
    });
  }

  async dispatch(session, {
    method,
    url,
    headers = {},
    body = null,
    bodyLimit,
    credentialsMode = 'same-origin',
  } = {}) {
    if (this.closed || this.used) {
      throw new DestinationFaultError('destination_fault_consumed', 'destination fault adapter is one-shot');
    }
    if (!session || typeof session.requestOnce !== 'function') {
      throw new DestinationFaultError('destination_fault_session_invalid', 'fault adapter requires a coordinator-owned HTTP session');
    }
    const destination = new URL(url);
    if (destination.origin !== this.targetOrigin || destination.username || destination.password || destination.hash
      || ['GET', 'HEAD'].includes(method) || !/^[A-Z]+$/u.test(method ?? '')) {
      throw new DestinationFaultError('destination_fault_request_refused', 'fault adapter accepts one exact-origin mutating request');
    }
    this.used = true;
    const relay = await new OneShotResetRelay({
      address: this.record.address,
      port: Number(this.target.port || (this.target.protocol === 'https:' ? 443 : 80)),
      connectTimeoutMs: this.connectTimeoutMs,
    }).listen();
    const resolvedAddressSha256 = sha256(`${this.record.family}:${this.record.address}`);
    const dispatcher = new Agent({
      connect: relayConnector(relay, this.target, this.connectTimeoutMs),
      connections: 1,
      pipelining: 1,
      maxHeaderSize: 32 * 1024,
    });
    try {
      let response;
      try {
        response = await session.requestOnce(method, destination.href, {
          rawBody: body,
          headers,
          bodyLimit,
          dispatcherOverride: dispatcher,
          credentialsMode,
        });
      } catch (error) {
        const faultWitness = relay.witness({ targetOrigin: this.targetOrigin, resolvedAddressSha256 });
        if (faultWitness.resetTriggered && faultWitness.downstreamBytesObserved > 0) {
          throw new DestinationFaultError(
            'destination_fault_ambiguous',
            'destination returned bytes after the mutation, then the downstream transport was reset',
            { ambiguous: true, faultWitness },
          );
        }
        throw new DestinationFaultError(
          'destination_fault_unproved',
          `destination fault did not reach the downstream reset point: ${error.code ?? 'transport_failed'}`,
          { faultWitness },
        );
      }
      throw new DestinationFaultError(
        'destination_fault_not_triggered',
        `destination fault request unexpectedly returned status ${response.status}`,
        { faultWitness: relay.witness({ targetOrigin: this.targetOrigin, resolvedAddressSha256 }) },
      );
    } finally {
      await relay.close();
      await dispatcher.close();
    }
  }

  async close() {
    if (!this.closed) {
      this.closed = true;
      await this.directDispatcher.close();
    }
  }
}
