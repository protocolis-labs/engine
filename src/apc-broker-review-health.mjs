// Advisory reviewer health. It is never consumed by the release gate.
const describe = reason => (/^inference_http_[1-5][0-9]{2}$/u.test(reason)
  ? `reviewer unreachable: HTTP ${reason.slice(-3)}` : reason);

export function startBrokerReviewHealth({ settings, reviewer, warn = () => {} }) {
  if (!settings || typeof settings !== 'object') {
    warn('APC broker warning: settings_unavailable. Transfers requiring review remain fail closed.');
    const state = Object.freeze({ reviewer: { status: 'indeterminate', reason: 'settings_unavailable', reviewers: [] } });
    return Object.freeze({ ready: Promise.resolve(), status: () => state });
  }
  const usesModel = settings.transferMode === 'approval' || (settings.transferMode === 'sobriety'
    && (settings.sobrietyPolicy === 'model' || (settings.sobrietyPolicy === 'tiered'
      && ['model', 'model-or-human'].includes(settings.sobrietyEscalation))));
  let state = Object.freeze({ reviewer: { status: usesModel ? 'checking' : 'disabled',
    reason: usesModel ? 'health_check_pending' : 'reviewer_not_required', reviewers: [] } });
  const ready = usesModel ? Promise.resolve().then(() => reviewer.healthCheck()).then(result => {
    state = Object.freeze({ ...state, reviewer: result });
    for (const row of Array.isArray(result.reviewers) ? result.reviewers : []) {
      if (row.status !== 'clear') warn(`APC broker reviewer ${row.index + 1} (${row.provider} ${row.model}) warning: ${describe(row.reason)}.`);
    }
    if (result.status !== 'clear') warn(`APC broker reviewer warning: ${describe(result.reason)}. Transfers requiring review remain fail closed.`);
  }).catch(() => {
    state = Object.freeze({ ...state, reviewer: { status: 'indeterminate', reason: 'health_check_failed', reviewers: [] } });
    warn('APC broker reviewer warning: health_check_failed. Transfers requiring review remain fail closed.');
  }) : Promise.resolve();
  return Object.freeze({ ready, status: () => state });
}
