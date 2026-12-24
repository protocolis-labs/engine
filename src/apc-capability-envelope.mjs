import { detectHostContext, declaredAgentName, callerKey } from './apc-host-context.mjs';
import { normalizeEffort, readHostfacts } from './hostfacts/reader.mjs';
import { hostfactsInstalled } from './hostfacts/installation.mjs';
import { normalizeComplexity, normalizeDriveMode, declaredModelValue } from './apc-capability-profile.mjs';

// Optional metadata is total and private: failed probes omit their field;
// only names and closed reason codes reach the capability journal.
export function capabilityEnvelope(env = {}, sessionLabel, settings = {}, options = {}) {
  const result = {}, metaDropped = [], metadataReasons = {};
  const drop = (field, reason = 'invalid') => { metaDropped.push(field); metadataReasons[field] = reason; };
  const attempt = (field, action) => { try { return action(); } catch { drop(field, 'unreadable'); return undefined; } };
  const hostCtx = attempt('hostCtx', () => detectHostContext(env));
  if (hostCtx) result.hostCtx = hostCtx;
  const agentName = attempt('agentName', () => declaredAgentName(env));
  if (agentName) result.agentName = agentName;
  const consumerId = attempt('consumerId', () => {
    const value = env.APC_CONSUMER_ID ?? options.consumerIdOverride;
    if (value === undefined || value === null) return null;
    if (typeof value !== 'string' || !value.trim() || value.length > 128) { drop('consumerId'); return null; }
    return value;
  });
  const model = (field, get) => attempt(field, () => {
    // (gear 3, Sol r3) the one rule, shared with the fast provider's facts.
    const value = declaredModelValue(get());
    if (value === undefined) { drop(field); return null; }
    return value;
  });
  const agentModel = model('environmentModel', () => env.APC_AGENT_MODEL);
  const settingsModel = model('settingsModel', () => {
    const value = settings.agentModel;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? Object.hasOwn(value, hostCtx?.host) ? value[hostCtx.host] : value.default : value;
  });
  if (options.legacy) {
    const key = consumerId ?? (hostCtx?.sessionKey ? callerKey({ hostCtx, sessionLabel }) : null);
    return { ...result, ...(key ? { consumerId: key } : {}), ...(agentName ? { agentName } : {}), ...(agentModel ?? settingsModel ? { agentModel: agentModel ?? settingsModel } : {}) };
  }
  if (consumerId) result.consumerId = consumerId;
  if (agentModel) result.environmentModel = agentModel;
  if (settingsModel) result.settingsModel = settingsModel;
  for (const [field, value, normalize] of [['complexity', env.APC_TASK_COMPLEXITY, normalizeComplexity],
    ['driveMode', env.APC_DRIVE_MODE, normalizeDriveMode],
    ['driveExpectedMode', env.APC_DRIVE_EXPECT_MODE, normalizeDriveMode]]) {
    if (value === undefined) continue;
    const normalized = normalize(value);
    if (normalized) result[field] = normalized;
    else drop(field);
  }
  if (env.APC_DRIVE_AVAILABLE !== undefined) {
    if (env.APC_DRIVE_AVAILABLE === '0' || env.APC_DRIVE_AVAILABLE === '1')
      result.driveAvailable = env.APC_DRIVE_AVAILABLE === '1';
    else drop('driveAvailable');
  }
  // Request options stay raw until the owner's ordinary malformed-key validator.
  if (env.APC_GEARBOX !== undefined) result.gearbox = env.APC_GEARBOX;
  if (env.APC_GEARBOX_DONE_TO_AGENT !== undefined) result.gearboxDoneToAgent = env.APC_GEARBOX_DONE_TO_AGENT;
  attempt('hostfacts', () => {
    if (!hostfactsInstalled({ ...options, env })) return;
    const read = readHostfacts({ env, hostCtx: hostCtx ?? {}, consumerId,
      now: options.now, fsApi: options.fsApi, platform: options.platform, home: options.home });
    if (read.facts) result.hostfacts = read.facts;
    else if (read.reason) drop('hostfacts', read.reason);
  });
  attempt('agentEffort', () => {
    const value = env.APC_AGENT_EFFORT ?? hostCtx?.effort;
    if (value === undefined) return;
    const effort = normalizeEffort(value, hostCtx?.host);
    if (effort) result.agentEffort = effort;
    else drop('agentEffort');
  });
  if (metaDropped.length) {
    result.metaDropped = [...new Set(metaDropped)];
    result.metadataReasons = metadataReasons;
  }
  return result;
}

export function stripCapabilityEnvelope(command) {
  const { agentName, agentModel, environmentModel, settingsModel, agentEffort, complexity, driveMode, driveExpectedMode, driveRoutingRevoked, driveAvailable, gearbox, gearboxDoneToAgent, gear, decider, drive, driveState, drivePageProof, documentIdentity, hostfacts, metaDropped, metadataReasons,
    batchIndex, batchSize, outputPrefix, hostCtx, consumerId, clientAgentId, invocationId, presentation, ...operation } = command;
  return operation;
}
