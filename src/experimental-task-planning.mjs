// A current caller decision, never environment, configuration, or artifact data.
export class ExperimentalTaskPlanningError extends Error {
  constructor() {
    super('task interpretation and workflow planning require explicit per-call experimentalTaskPlanning: true');
    this.name = 'ExperimentalTaskPlanningError';
    this.code = 'experimental_task_planning_opt_in_required';
  }
}

export function requireExperimentalTaskPlanning(enabled) {
  if (enabled !== true) throw new ExperimentalTaskPlanningError();
}
