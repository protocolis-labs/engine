import { mintRequestApprovalGrant } from './request-approval-gate.mjs';

export function pendingRelayRequests({ engine, coldFlows }) {
  const rows = engine.pendingRequestApprovals();
  const child = coldFlows?.lifecycleEngine?.child;
  return child && child !== engine ? [...rows, ...child.pendingRequestApprovals()] : rows;
}

function adapterOwner(coldFlows, jobId) {
  for (const [flowId, state] of coldFlows?.flows ?? []) {
    if (!state.adapterAdmission) continue;
    const childJobId = state.adapterAdmission.jobId ?? coldFlows.journal
      .readLifecycleRun(state.adapterAdmission.runId)?.payload?.activeChild?.jobId;
    if (childJobId === jobId) return flowId;
  }
  return null;
}

function lifecycleOwner(coldFlows, jobId) {
  const parent = coldFlows?.lifecycleEngine;
  if (!parent?.child?.jobs.has(jobId)) return null;
  const rows = parent.journal.database.prepare("SELECT run_id FROM lifecycle_runs WHERE phase = 'edge_approval_required' AND owner_generation = ? AND json_extract(payload_json, '$.activeChild.jobId') = ?").all(parent.ownerGeneration, jobId);
  return rows.length === 1 ? rows[0].run_id : null;
}

// Called only after the coordinator's private Relay capability check. Test PIN verification is injectable here,
// never a socket field. The grant remains an in-process, one-use object.
export async function approveRelayRequest({ engine, coldFlows, input, mint = mintRequestApprovalGrant }) {
  const standalone = typeof input.jobId === 'string';
  const pending = pendingRelayRequests({engine,coldFlows}).find(item => standalone
    ? item.jobId === input.jobId && item.flowId === null && item.operationId === null
    : item.flowId === input.flowId && item.operationId === input.operationId && item.flowId !== null);
  if (!pending || pending.display.displaySha256 !== input.displaySha256) return { ok: false, code: 'broker_transfer_invalid' };
  const minted = mint({ pin: input.pin, displaySha256: input.displaySha256 });
  if (!minted.ok) return { ok: false, code: minted.code };
  if (standalone) {
    const flowId = adapterOwner(coldFlows, pending.jobId);
    if (flowId !== null) {
      const owner = engine.jobs.has(pending.jobId) ? engine : coldFlows.lifecycleEngine.child;
      const challenge = owner.authorizeRequestJob({ jobId: pending.jobId, humanGrant: minted.grant, displaySha256: input.displaySha256 });
      await coldFlows.dispatchAdapterFirstEdge({flowId,challenge,yes:true});
      return { ok:true, approved:true, jobId:pending.jobId };
    }
    const runId = lifecycleOwner(coldFlows, pending.jobId);
    if (runId !== null) {
      const run = coldFlows.lifecycleEngine.journal.readLifecycleRun(runId);
      await coldFlows.lifecycleEngine.executePreparedEdge({runId,challenge:run.payload.activeChild.approvalChallenge,yes:true,
        humanGrant:minted.grant,displaySha256:input.displaySha256});
      return { ok:true, approved:true, jobId:pending.jobId };
    }
    const approved = engine.approveRequestJob({ jobId: pending.jobId, humanGrant: minted.grant, displaySha256: input.displaySha256 });
    if (approved?.status !== 'approved') return { ok: false, code: 'broker_transfer_invalid' };
    void engine.resumeJob(pending.jobId).catch(() => {});
    return { ok: true, approved: true, jobId: pending.jobId };
  }
  const identity = { flowId: pending.flowId, operationId: pending.operationId };
  const approved = await coldFlows.approveWarmSourceAction({ ...identity, humanGrant: minted.grant });
  if (approved?.sourceAction?.status !== 'approved') return { ok: false, code: 'broker_transfer_invalid' };
  void coldFlows.resumeWarmSourceAction(identity).catch(() => {});
  return { ok: true, approved: true, operationId: pending.operationId };
}
