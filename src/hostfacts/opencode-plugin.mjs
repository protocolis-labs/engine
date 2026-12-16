// apc-hostfacts-v1: opt-in OpenCode plugin. Sources: tools/hostfacts/OPENCODE-SOURCES.md.
import { effortValue, writeFacts } from './common.mjs';

const identity = (value) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/.test(value) ? value : null;
const modelId = (value) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$/.test(value) ? value : null;

function effectiveEffort(options) {
  // These are resolved request options, never a user-defined variant label or numeric budget.
  const value = options?.reasoningEffort ?? options?.reasoning?.effort
    ?? options?.effort ?? options?.reasoningConfig?.maxReasoningEffort;
  return effortValue('opencode', 'reasoning-effort', value);
}

export default async function APCHostfactsPlugin(_context, options = {}) {
  const env = options.env ?? process.env;
  const sessions = new Map();
  const safe = (fn) => async (...args) => {
    try { await fn(...args); }
    catch { if (env.APC_HOSTFACTS_DEBUG === '1') process.stderr.write('apc-hostfacts-v1: OpenCode hook failed\n'); }
  };
  const remember = async (session, model, effort) => {
    const sessionID = identity(session), requestModel = modelId(model);
    if (!sessionID || !requestModel) return;
    sessions.set(sessionID, { requestModel, effort });
    await writeFacts({ host: 'opencode', hostSession: sessionID, agentId: sessionID,
      binding: 'call', requestModel, effort }, { env });
  };
  return {
    'chat.message': safe(async (input, output) => {
      // A new message has a selected model but no resolved provider effort yet.
      await remember(input?.sessionID, output?.message?.model?.modelID ?? input?.model?.modelID, null);
    }),
    'chat.params': safe(async (input, output) => {
      await remember(input?.sessionID, input?.model?.id, effectiveEffort(output?.options));
    }),
    'shell.env': safe(async (input, output) => {
      const sessionID = identity(input?.sessionID);
      if (!sessionID || !output?.env || typeof output.env !== 'object') return;
      const facts = sessions.get(sessionID);
      // Empty unknowns shadow inherited parent declarations. Never borrow another session's model.
      Object.assign(output.env, { APC_AGENT_MODEL: facts?.requestModel ?? '',
        APC_HOST: 'opencode', APC_AGENT_EFFORT: facts?.effort?.value ?? '', APC_HOST_SESSION: sessionID,
        APC_CONSUMER_ID: sessionID });
    }),
    dispose: safe(async () => { sessions.clear(); }),
  };
}
