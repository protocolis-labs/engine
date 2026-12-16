import {
  authenticatedSessionAuthorityAnchorFromRestoreAuthority,
  authenticatedSessionAuthorityAnchorSha256,
  validateCheckpointAuthorityKeyring,
} from './authenticated-session-checkpoint-keyring.mjs';

const FLOW_RECONCILIATION_SCHEMA =
  'apc-authenticated-session-authority-externalization-reconciliation.v1';
const SCAN_RECONCILIATION_SCHEMA =
  'apc-authenticated-session-authority-externalization-reconciliation-scan.v1';
const PENDING_SCHEMA =
  'apc-authenticated-session-authority-externalization-pending.v1';
const PENDING_PAGE_SCHEMA =
  'apc-authenticated-session-authority-externalization-page.v1';
const SCOPE_PAGE_SCHEMA =
  'apc-authenticated-session-authority-externalization-scope-page.v1';

const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
export const MAX_AUTHENTICATED_SESSION_AUTHORITY_RECONCILIATION_SCOPES = 65_536;
const JOURNAL_METHODS = [
  'acknowledgeAuthenticatedSessionAuthorityExternalization',
  'listAuthenticatedSessionAuthorityExternalizationScopes',
  'listPendingAuthenticatedSessionAuthorityExternalizations',
  'readAuthenticatedSessionAuthorityHead',
  'readPendingAuthenticatedSessionAuthorityExternalization',
];
const DRIVER_DEPENDENCIES = new WeakMap();

export class AuthenticatedSessionAuthorityExternalizationError extends Error {
  constructor(code, message, { cause } = {}) {
    super(message);
    this.name = 'AuthenticatedSessionAuthorityExternalizationError';
    this.code = code;
    if (cause !== undefined) this.cause = cause;
  }
}

function fail(code, message, cause = undefined) {
  throw new AuthenticatedSessionAuthorityExternalizationError(
    code,
    message,
    { cause },
  );
}

function driverError(error, fallbackCode, context) {
  if (error instanceof AuthenticatedSessionAuthorityExternalizationError) return error;
  const code = typeof error?.code === 'string' && error.code.length > 0
    ? error.code : fallbackCode;
  const detail = typeof error?.message === 'string' && error.message.length > 0
    ? `: ${error.message}` : '';
  return new AuthenticatedSessionAuthorityExternalizationError(
    code,
    `${context}${detail}`,
    { cause: error },
  );
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  return actual.length === wanted.length
    && actual.every((key, index) => key === wanted[index]);
}

function checkedFlowId(flowId, field = 'flow identity') {
  if (!UUID.test(flowId ?? '')) {
    fail(
      'authenticated_session_authority_externalization_identity_invalid',
      `${field} is invalid`,
    );
  }
  return flowId;
}

function checkedPageLimit(pageLimit) {
  if (!Number.isSafeInteger(pageLimit) || pageLimit < 1 || pageLimit > 256) {
    fail(
      'authenticated_session_authority_externalization_page_invalid',
      'authority reconciliation page size must be between 1 and 256',
    );
  }
  return pageLimit;
}

function checkedNow(now) {
  let value;
  try {
    value = now();
  } catch (error) {
    throw driverError(
      error,
      'authenticated_session_authority_externalization_time_invalid',
      'authority reconciliation clock failed',
    );
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    fail(
      'authenticated_session_authority_externalization_time_invalid',
      'authority reconciliation clock returned an invalid time',
    );
  }
  return value;
}

function checkedHead(head, flowId, expectedStatus = null) {
  if (!head || typeof head !== 'object' || Array.isArray(head)
    || head.flowId !== flowId
    || !Number.isSafeInteger(head.authorityRevision)
    || head.authorityRevision < 1
    || !head.restoreAuthority || typeof head.restoreAuthority !== 'object'
    || head.restoreAuthority.scope !== flowId
    || head.restoreAuthority.authorityRevision !== head.authorityRevision
    || !head.externalization || typeof head.externalization !== 'object'
    || !['pending', 'externalized', 'unqualified'].includes(
      head.externalization.status,
    )
    || expectedStatus !== null && head.externalization.status !== expectedStatus) {
    fail(
      'authenticated_session_authority_externalization_state_invalid',
      'journal returned an invalid authenticated-session authority head',
    );
  }
  return head;
}

function checkedPending(pending, flowId) {
  if (!exactKeys(pending, ['schema', 'head', 'targetAuthorityAnchorSha256'])
    || pending.schema !== PENDING_SCHEMA
    || !SHA256_HEX.test(pending.targetAuthorityAnchorSha256 ?? '')) {
    fail(
      'authenticated_session_authority_externalization_state_invalid',
      'journal returned an invalid pending authority proof',
    );
  }
  checkedHead(pending.head, flowId, 'pending');
  return pending;
}

function checkedAnchorDigest(anchor, context) {
  try {
    return anchor === null
      ? null : authenticatedSessionAuthorityAnchorSha256(anchor);
  } catch (error) {
    throw driverError(
      error,
      'authenticated_session_authority_externalization_anchor_invalid',
      context,
    );
  }
}

function flowResult({
  flowId,
  status,
  authorityRevision = null,
  advanced = false,
  recovered = false,
}) {
  return Object.freeze({
    schema: FLOW_RECONCILIATION_SCHEMA,
    flowId,
    status,
    authorityRevision,
    advanced,
    recovered,
  });
}

export class AuthenticatedSessionAuthorityExternalizationDriver {
  #journal;
  #keyring;
  #now;

  constructor(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) {
      fail(
        'authenticated_session_authority_externalization_driver_contract_invalid',
        'authority externalization driver options are invalid',
      );
    }
    const { journal, keyring, now = () => Date.now() } = options;
    if (!journal || typeof journal !== 'object'
      || JOURNAL_METHODS.some(method => typeof journal[method] !== 'function')
      || typeof now !== 'function') {
      fail(
        'authenticated_session_authority_externalization_driver_contract_invalid',
        'authority externalization driver dependencies do not implement the fixed contract',
      );
    }
    try {
      this.#keyring = validateCheckpointAuthorityKeyring(keyring);
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_driver_contract_invalid',
        'authority externalization keyring contract is invalid',
      );
    }
    this.#journal = journal;
    this.#now = now;
    DRIVER_DEPENDENCIES.set(this, { journal, keyring: this.#keyring });
  }

  #readPending(flowId) {
    let pending;
    try {
      pending = this.#journal
        .readPendingAuthenticatedSessionAuthorityExternalization(flowId);
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_read_failed',
        'pending authority proof read failed',
      );
    }
    return pending === null ? null : checkedPending(pending, flowId);
  }

  #readHead(flowId) {
    try {
      return this.#journal.readAuthenticatedSessionAuthorityHead(flowId);
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_read_failed',
        'authority head read failed',
      );
    }
  }

  #readAnchor(flowId) {
    try {
      return this.#keyring.readAuthorityAnchor(flowId);
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_read_failed',
        'external authority anchor read failed',
      );
    }
  }

  #acknowledge(flowId, observedAuthorityAnchor) {
    try {
      return this.#journal.acknowledgeAuthenticatedSessionAuthorityExternalization({
        flowId,
        observedAuthorityAnchor,
        nowMs: checkedNow(this.#now),
      });
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_acknowledgement_failed',
        'authority acknowledgement failed',
      );
    }
  }

  #verifyAcknowledgementResult(result, flowId) {
    if (!exactKeys(result, ['acknowledged', 'head'])
      || typeof result.acknowledged !== 'boolean') {
      fail(
        'authenticated_session_authority_externalization_acknowledgement_invalid',
        'journal returned an invalid authority acknowledgement',
      );
    }
    checkedHead(result.head, flowId, 'externalized');
    return result;
  }

  #verifyFinalExternalization(flowId, expectedHead, targetDigest) {
    const pending = this.#readPending(flowId);
    const head = this.#readHead(flowId);
    const observed = this.#readAnchor(flowId);
    if (pending !== null || head === null) {
      fail(
        'authenticated_session_authority_externalization_acknowledgement_incomplete',
        'authority acknowledgement did not settle the journal head',
      );
    }
    checkedHead(head, flowId, 'externalized');
    if (head.authorityRevision !== expectedHead.authorityRevision
      || 'authorityHeadSha256' in expectedHead
        && head.authorityHeadSha256 !== expectedHead.authorityHeadSha256
      || checkedAnchorDigest(
        observed,
        'final external authority anchor is invalid',
      ) !== targetDigest) {
      fail(
        'authenticated_session_authority_externalization_readback_mismatch',
        'authority acknowledgement readback does not match the exact target',
      );
    }
    return { head, observed };
  }

  #reconcilePending(flowId, pending) {
    const targetDigest = pending.targetAuthorityAnchorSha256;
    const current = this.#readAnchor(flowId);
    const currentDigest = checkedAnchorDigest(
      current,
      'external authority predecessor is invalid',
    );
    let observed = current;
    let advanced = false;
    let recovered = currentDigest === targetDigest;

    if (!recovered) {
      let candidate;
      try {
        candidate = authenticatedSessionAuthorityAnchorFromRestoreAuthority(
          current,
          pending.head.restoreAuthority,
        );
      } catch (error) {
        throw driverError(
          error,
          'authenticated_session_authority_externalization_predecessor_refused',
          'external authority predecessor cannot derive the pending journal target',
        );
      }
      if (checkedAnchorDigest(
        candidate,
        'derived external authority candidate is invalid',
      ) !== targetDigest) {
        fail(
          'authenticated_session_authority_externalization_target_mismatch',
          'derived external authority candidate differs from the pending target proof',
        );
      }

      let casResult;
      let casError = null;
      try {
        casResult = this.#keyring.advanceAuthorityAnchor(current, candidate);
      } catch (error) {
        casError = error;
      }
      if (casError === null && typeof casResult !== 'boolean') {
        fail(
          'authenticated_session_authority_externalization_cas_invalid',
          'external authority CAS returned an invalid result',
        );
      }
      observed = this.#readAnchor(flowId);
      const observedDigest = checkedAnchorDigest(
        observed,
        'external authority CAS readback is invalid',
      );
      if (observedDigest !== targetDigest) {
        if (casError !== null) {
          throw driverError(
            casError,
            'authenticated_session_authority_externalization_cas_failed',
            'external authority CAS failed without exact target readback',
          );
        }
        fail(
          casResult
            ? 'authenticated_session_authority_externalization_readback_mismatch'
            : 'authenticated_session_authority_externalization_cas_lost',
          casResult
            ? 'external authority CAS readback differs from its exact target'
            : 'external authority CAS was lost to a non-target anchor',
        );
      }
      advanced = casResult === true;
      recovered = casResult !== true || casError !== null;
    }

    let acknowledgement;
    try {
      acknowledgement = this.#acknowledge(flowId, observed);
      this.#verifyAcknowledgementResult(acknowledgement, flowId);
    } catch (error) {
      const pendingAfterError = this.#readPending(flowId);
      if (pendingAfterError !== null) throw error;
      const verified = this.#verifyFinalExternalization(
        flowId,
        pending.head,
        targetDigest,
      );
      let replay;
      try {
        replay = this.#acknowledge(flowId, verified.observed);
        this.#verifyAcknowledgementResult(replay, flowId);
      } catch (replayError) {
        throw new AuthenticatedSessionAuthorityExternalizationError(
          'authenticated_session_authority_externalization_acknowledgement_recovery_failed',
          'committed authority acknowledgement could not be verified idempotently',
          { cause: replayError },
        );
      }
      if (replay.acknowledged !== false) {
        fail(
          'authenticated_session_authority_externalization_acknowledgement_recovery_failed',
          'authority acknowledgement replay did not prove an existing settlement',
          error,
        );
      }
      recovered = true;
    }

    this.#verifyFinalExternalization(flowId, pending.head, targetDigest);
    return flowResult({
      flowId,
      status: 'externalized',
      authorityRevision: pending.head.authorityRevision,
      advanced,
      recovered,
    });
  }

  #reconcileExternalized(flowId, head, current) {
    checkedHead(head, flowId, 'externalized');
    if (current === null) {
      fail(
        'authenticated_session_authority_externalization_external_behind',
        'external authority anchor is missing for an externalized journal head',
      );
    }
    const targetDigest = checkedAnchorDigest(
      current,
      'externalized authority anchor is invalid',
    );
    const result = this.#verifyAcknowledgementResult(
      this.#acknowledge(flowId, current),
      flowId,
    );
    if (result.acknowledged !== false) {
      fail(
        'authenticated_session_authority_externalization_state_invalid',
        'externalized authority verification unexpectedly changed journal state',
      );
    }
    this.#verifyFinalExternalization(flowId, head, targetDigest);
    return flowResult({
      flowId,
      status: 'externalized',
      authorityRevision: head.authorityRevision,
    });
  }

  reconcileFlow(flowId) {
    const checked = checkedFlowId(flowId);
    try {
      const pending = this.#readPending(checked);
      if (pending !== null) return this.#reconcilePending(checked, pending);

      const head = this.#readHead(checked);
      const current = this.#readAnchor(checked);
      if (head === null && current === null) {
        return flowResult({ flowId: checked, status: 'unenrolled' });
      }
      if (head === null) {
        fail(
          'authenticated_session_authority_externalization_external_orphan',
          'external authority anchor has no surviving journal scope',
        );
      }
      return this.#reconcileExternalized(checked, head, current);
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_reconciliation_failed',
        `authority reconciliation failed for ${checked}`,
      );
    }
  }

  #consumeScanBudget(budget, itemCount, pass) {
    budget.pages += 1;
    budget.items += itemCount;
    budget.passPages[pass] += 1;
    budget.passItems[pass] += itemCount;
    if (budget.pages > budget.maximumPages
      || budget.items > budget.maximumItems
      || budget.passPages[pass] > budget.maximumPagesPerPass
      || budget.passItems[pass]
        > MAX_AUTHENTICATED_SESSION_AUTHORITY_RECONCILIATION_SCOPES) {
      fail(
        'authenticated_session_authority_externalization_inventory_overflow',
        'authority reconciliation inventory exceeds its fixed startup bound',
      );
    }
  }

  #pendingPass(pageLimit, budget) {
    let afterFlowId = null;
    let reconciled = 0;
    do {
      let page;
      try {
        page = this.#journal.listPendingAuthenticatedSessionAuthorityExternalizations({
          afterFlowId,
          limit: pageLimit,
        });
      } catch (error) {
        throw driverError(
          error,
          'authenticated_session_authority_externalization_inventory_failed',
          'pending authority inventory failed',
        );
      }
      if (!exactKeys(page, ['schema', 'items', 'nextAfterFlowId'])
        || page.schema !== PENDING_PAGE_SCHEMA || !Array.isArray(page.items)
        || page.items.length > pageLimit) {
        fail(
          'authenticated_session_authority_externalization_inventory_invalid',
          'journal returned an invalid pending authority page',
        );
      }
      this.#consumeScanBudget(budget, page.items.length, 'pending');
      let previous = afterFlowId;
      for (const item of page.items) {
        const flowId = item?.head?.flowId;
        checkedFlowId(flowId, 'pending authority inventory flow identity');
        checkedPending(item, flowId);
        if (previous !== null && flowId <= previous) {
          fail(
            'authenticated_session_authority_externalization_inventory_invalid',
            'pending authority inventory is not strictly ordered',
          );
        }
        this.reconcileFlow(flowId);
        previous = flowId;
        reconciled += 1;
      }
      const next = page.nextAfterFlowId;
      if (next !== null && (!UUID.test(next ?? '')
        || page.items.length === 0
        || next !== page.items.at(-1).head.flowId
        || afterFlowId !== null && next <= afterFlowId)) {
        fail(
          'authenticated_session_authority_externalization_inventory_invalid',
          'pending authority inventory cursor did not advance exactly',
        );
      }
      afterFlowId = next;
    } while (afterFlowId !== null);
    return reconciled;
  }

  #scopePass(pageLimit, budget, pass = 'scopes') {
    let afterFlowId = null;
    let reconciled = 0;
    do {
      let page;
      try {
        page = this.#journal.listAuthenticatedSessionAuthorityExternalizationScopes({
          afterFlowId,
          limit: pageLimit,
        });
      } catch (error) {
        throw driverError(
          error,
          'authenticated_session_authority_externalization_inventory_failed',
          'authority scope inventory failed',
        );
      }
      if (!exactKeys(page, ['schema', 'flowIds', 'nextAfterFlowId'])
        || page.schema !== SCOPE_PAGE_SCHEMA || !Array.isArray(page.flowIds)
        || page.flowIds.length > pageLimit) {
        fail(
          'authenticated_session_authority_externalization_inventory_invalid',
          'journal returned an invalid authority scope page',
        );
      }
      this.#consumeScanBudget(budget, page.flowIds.length, pass);
      let previous = afterFlowId;
      for (const flowId of page.flowIds) {
        checkedFlowId(flowId, 'authority scope inventory flow identity');
        if (previous !== null && flowId <= previous) {
          fail(
            'authenticated_session_authority_externalization_inventory_invalid',
            'authority scope inventory is not strictly ordered',
          );
        }
        this.reconcileFlow(flowId);
        previous = flowId;
        reconciled += 1;
      }
      const next = page.nextAfterFlowId;
      if (next !== null && (!UUID.test(next ?? '')
        || page.flowIds.length === 0
        || next !== page.flowIds.at(-1)
        || afterFlowId !== null && next <= afterFlowId)) {
        fail(
          'authenticated_session_authority_externalization_inventory_invalid',
          'authority scope inventory cursor did not advance exactly',
        );
      }
      afterFlowId = next;
    } while (afterFlowId !== null);
    return reconciled;
  }

  reconcileAll(options = {}) {
    if (!options || typeof options !== 'object' || Array.isArray(options)) {
      fail(
        'authenticated_session_authority_externalization_page_invalid',
        'authority reconciliation scan options are invalid',
      );
    }
    const { pageLimit = 64 } = options;
    const checkedLimit = checkedPageLimit(pageLimit);
    try {
      const maximumPages = Math.ceil(
        MAX_AUTHENTICATED_SESSION_AUTHORITY_RECONCILIATION_SCOPES
          / checkedLimit,
      ) + 1;
      const budget = {
        items: 0,
        maximumItems:
          MAX_AUTHENTICATED_SESSION_AUTHORITY_RECONCILIATION_SCOPES * 3,
        maximumPages: maximumPages * 3,
        maximumPagesPerPass: maximumPages,
        pages: 0,
        passItems: { pending: 0, scopes: 0, rescan: 0 },
        passPages: { pending: 0, scopes: 0, rescan: 0 },
      };
      const pendingReconciled = this.#pendingPass(checkedLimit, budget);
      const scopesVerified = this.#scopePass(checkedLimit, budget);
      const scopesRescanned = this.#scopePass(checkedLimit, budget, 'rescan');
      return Object.freeze({
        schema: SCAN_RECONCILIATION_SCHEMA,
        pendingReconciled,
        scopesVerified,
        scopesRescanned,
      });
    } catch (error) {
      throw driverError(
        error,
        'authenticated_session_authority_externalization_reconciliation_failed',
        'authority reconciliation scan failed',
      );
    }
  }
}

export function authenticatedSessionAuthorityExternalizationDriverMatches(
  driver,
  options = {},
) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) return false;
  const dependencies = DRIVER_DEPENDENCIES.get(driver);
  return dependencies !== undefined
    && dependencies.journal === options.journal
    && dependencies.keyring === options.keyring;
}

export const authenticatedSessionAuthorityExternalizationDriverVersion = () =>
  'p1-authenticated-session-authority-externalization-driver-v1';
