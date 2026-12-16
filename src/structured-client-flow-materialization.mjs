import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import {
  compileStructuredClientFlowLifecycleSelection,
  validateStructuredClientFlowOperationSelection,
  validateAuthenticatedClientFlowOperationCatalog,
} from './client-flow-operation-catalog.mjs';
import {
  captureStructuredOperationSelection,
  snapshotStructuredOperationOptions,
} from './structured-operation-selection.mjs';
import {
  verifyApplicationAmbientSessionTransportProofSource,
} from './application-ambient-session-transport.mjs';
import {
  validateApplicationHeaderSecurityIntent,
} from './application-header-security-intent.mjs';
import { materializeApplicationSourceFetch } from './application-source-fetch-materialization.mjs';
import { publicRequestHeadersAreAuthorityFree } from './public-request-authority.mjs';
import { validateAuthenticatedDeploymentWitness } from './authenticated-deployment-witness.mjs';
import { materializeCallSiteRequest, CALL_SITE_FETCH_CONTRACT } from './application-call-site-request.mjs';
import { verifyCallSiteSourceBinding } from './application-call-site-operations.mjs';

const ROLES = ['provision', 'readback', 'cleanup'];
const OPTIONS = ['selection', 'forgeInput', 'operationCatalog', 'arguments', 'trustedKeyIds', 'nowMs'];
const sha256 = value => createHash('sha256').update(value).digest('hex');
const encode = value => canonicalJson(value, {
  maxDepth: 256, maxNodes: 2_000_000, maxBytes: 128 * 1024 * 1024,
});
const clone = value => JSON.parse(encode(value));
const same = (left, right) => encode(left) === encode(right);
const digest = (domain, value) => sha256(`${domain}\0${encode(value)}`);

export class StructuredClientFlowMaterializationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StructuredClientFlowMaterializationError';
    this.code = code;
  }
}
function fail(code, message) {
  throw new StructuredClientFlowMaterializationError(code, message);
}
function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}
function authority() {
  return {
    dispatchAuthority: false, capabilityAuthority: false, promotionAuthority: false,
    warmInstallationAuthority: false, lifecycleAuthority: false, approvalAuthority: false,
    retryAuthority: false,
  };
}

function admittedSourceOperation(checked, source, binding) {
  const operations = checked.forgeInput.body.payload.result.operations
    .filter(operation => operation.id === binding.rawOperationId);
  if (operations.length !== 1) {
    fail('structured_materialization_operation_detached', 'selected raw operation is not exact-one');
  }
  const operation = operations[0];
  const template = operation.requestTemplate;
  if (!template || template.transportClosure !== 'proved'
    || !Array.isArray(template.unresolvedProofObligations)
    || template.unresolvedProofObligations.length !== 0
    || operation.destinationProof?.status !== 'proved'
    || operation.destinationProof.targetOrigin !== source.applicationOrigin
    || operation.securityMode !== 'opaque-session'
    || operation.effectClass !== binding.effectClass) {
    fail('structured_materialization_request_open', 'selected source request is not closed');
  }
  const { templateSha256, ...core } = template;
  if (templateSha256 !== sha256(canonicalJson(core))) {
    fail('structured_materialization_template_detached', 'selected request template digest is stale');
  }
  const ambient = verifyApplicationAmbientSessionTransportProofSource({
    proof: operation.ambientSessionTransportProof, operation,
    artifacts: checked.forgeInput.body.payload.artifacts,
  });
  const security = validateApplicationHeaderSecurityIntent(operation.headerSecurityIntent);
  const recipes = security.intents.filter(item => item.kind === 'ambient_session_cookie_transport');
  if (security.intents.length !== 1 || recipes.length !== 1
    || !['include', 'same-origin'].includes(ambient.fetchContract.credentialsMode)
    || recipes[0].credentialsMode !== ambient.fetchContract.credentialsMode
    || recipes[0].transportProofSha256 !== ambient.proofSha256
    || security.operationId !== operation.id || security.method !== operation.method
    || security.targetOrigin !== source.applicationOrigin
    || security.requestTemplateSha256 !== templateSha256) {
    fail('structured_materialization_security_detached', 'selected source security binding differs');
  }
  return { operation, ambient, security };
}

// REQUEST33: call-site mappings are inferred. Source bindings check acquired bytes only; approval and readback decide execution.
function materializeCallSiteOperation(checked, source, selected, argumentsValue, runtimeBaseUrl) {
  const operations = checked.forgeInput.body.payload.result.operations
    .filter(operation => operation.id === selected.rawOperationId);
  const operation = operations.length === 1 ? operations[0] : null;
  if (!operation || operation.destinationProof?.status !== 'inferred_from_client_code' || operation.destinationProof.kind !== 'client-call'
    || operation.destinationProof.targetOrigin !== source.applicationOrigin || operation.securityMode !== 'opaque-session'
    || operation.effectClass !== selected.effectClass) {
    fail('structured_materialization_request_open', 'selected call-site inference is detached');
  }
  const proof = verifyCallSiteSourceBinding({ operation, artifacts: checked.forgeInput.body.payload.artifacts });
  if (!proof) fail('structured_materialization_transport_detached', 'call-site binding differs from acquired source');
  const names = selected.requestArgumentNames ?? selected.argumentNames;
  const args = Object.fromEntries(names.map(name => [name, argumentsValue[name]]));
  const request = materializeCallSiteRequest({ operation, runtimeBaseUrl, arguments: args });
  if (!publicRequestHeadersAreAuthorityFree(request.headers)) {
    fail('structured_materialization_headers_unclassified', 'source request contains unclassified public headers');
  }
  return { request, binding: {
    ...clone(selected), requestSha256: digest('APC-STRUCTURED-SOURCE-REQUEST-V1', request),
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    destinationProofSha256: sha256(encode(operation.destinationProof)),
    inferenceStatus: 'inferred_from_client_code',
    sourceBindingSha256: proof.bindingSha256,
    headerSecurityIntentSha256: sha256(encode(CALL_SITE_FETCH_CONTRACT)),
    source: clone(request.source),
  } };
}

function materializeSelectedOperation(checked, source, selected, argumentsValue, runtimeBaseUrl) {
  const raw = checked.forgeInput.body.payload.result.operations.find(item => item.id === selected.rawOperationId);
  if (raw?.clientCall) return materializeCallSiteOperation(checked, source, selected, argumentsValue, runtimeBaseUrl);
  const { operation, ambient, security } = admittedSourceOperation(checked, source, selected);
  const args = Object.fromEntries((selected.requestArgumentNames ?? selected.argumentNames)
    .map(name => [name, argumentsValue[name]]));
  const request = materializeApplicationSourceFetch({
    operation, artifacts: checked.forgeInput.body.payload.artifacts.map(({ url, source, bodySha256 }) => ({
      url, source, bodySha256,
    })),
    runtimeBaseUrl, arguments: args,
  });
  if (!same(request.fetchContract, ambient.fetchContract)) {
    fail('structured_materialization_transport_detached', 'source request and current ambient transport differ');
  }
  if (!publicRequestHeadersAreAuthorityFree(request.headers)) {
    fail('structured_materialization_headers_unclassified', 'source request contains unclassified public headers');
  }
  return { request, binding: {
    ...clone(selected), requestSha256: digest('APC-STRUCTURED-SOURCE-REQUEST-V1', request),
    requestTemplateSha256: operation.requestTemplate.templateSha256,
    destinationProofSha256: sha256(encode(operation.destinationProof)),
    ambientTransportProofSha256: ambient.proofSha256,
    headerSecurityIntentSha256: sha256(encode(security)),
    source: clone(request.source),
  } };
}

/** Pure current-source materialization, not lifecycle admission or dispatch.
 * Requests contain caller-derived private values: keep them execution-local.
 * The digest-only record never grants authority to send those requests. */
export function materializeStructuredClientFlowLifecycleSelection(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  let selection;
  try { selection = clone(top.selection); } catch {
    fail('structured_materialization_selection_invalid', 'selection is not inert canonical data');
  }
  const nowMs = top.nowMs ?? Date.now();
  const selectedOperations = Object.fromEntries(ROLES.map(role => [role, selection?.roles?.[role]?.operationId]));
  const captured = captureStructuredOperationSelection({
    selectedOperationId: selectedOperations.provision,
    arguments: top.arguments ?? {}, executeRead: false,
  });
  const checked = validateAuthenticatedClientFlowOperationCatalog(top.operationCatalog, {
    forgeInput: top.forgeInput, trustedKeyIds: top.trustedKeyIds, nowMs,
  });
  const rebuilt = compileStructuredClientFlowLifecycleSelection({
    forgeInput: checked.forgeInput, operationCatalog: top.operationCatalog, selectedOperations,
    arguments: captured.arguments, trustedKeyIds: top.trustedKeyIds, nowMs,
  });
  if (!same(selection, rebuilt)) {
    fail('structured_materialization_selection_detached', 'selection differs from current source, roles or arguments');
  }
  const witness = validateAuthenticatedDeploymentWitness(checked.forgeInput.body.provenance.witness, {
    trustedKeyIds: top.trustedKeyIds, nowMs,
  });
  const runtimeBaseUrl = witness.statement.predicate.authenticatedEntry.url;
  const requests = {};
  const bindings = {};
  for (const role of ROLES) {
    const { request, binding } = materializeSelectedOperation(
      checked, rebuilt.source, rebuilt.roles[role], captured.arguments, runtimeBaseUrl,
    );
    requests[role] = request;
    bindings[role] = binding;
  }
  const core = {
    schema: 'apc-structured-client-flow-request-materialization.v1', status: 'materialized',
    selectionSha256: rebuilt.selectionSha256, argumentsSha256: rebuilt.argumentsSha256,
    source: clone(rebuilt.source), roles: bindings, targetRequests: 0, authority: authority(),
    // Legacy URL/template lowering can disagree with these exact source
    // expressions. This stage does not certify that old generated program as
    // byte-equivalent or authorize installing/dispatching either request.
    catalogProgramByteEquivalenceProved: false,
  };
  return freeze({
    record: { ...core, materializationSha256: digest('APC-STRUCTURED-CLIENT-FLOW-MATERIALIZATION-V1', core) },
    requests,
  });
}

/** Recompute against fresh current catalog/forge and re-supplied arguments.
 * A self-consistent or re-digested materialization alone is never accepted. */
export function validateStructuredClientFlowLifecycleMaterialization(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    fail('structured_materialization_invalid', 'materialization is not inert canonical data');
  }
  const expected = materializeStructuredClientFlowLifecycleSelection(input);
  if (!same(actual, expected)) {
    fail('structured_materialization_detached', 'materialization differs from current source requests');
  }
  return expected;
}

/** Materialize exactly one explicitly selected source operation. No unrelated
 * lifecycle role, graph or task-language interpretation is required. */
export function materializeStructuredClientFlowOperationSelection(input = {}) {
  const top = snapshotStructuredOperationOptions(input, OPTIONS);
  const options = { ...top, nowMs: top.nowMs ?? Date.now() };
  const selection = validateStructuredClientFlowOperationSelection(top.selection, {
    forgeInput: top.forgeInput, operationCatalog: top.operationCatalog,
    arguments: top.arguments ?? {}, trustedKeyIds: top.trustedKeyIds, nowMs: options.nowMs,
  });
  const checked = validateAuthenticatedClientFlowOperationCatalog(top.operationCatalog, {
    forgeInput: top.forgeInput, trustedKeyIds: top.trustedKeyIds, nowMs: options.nowMs,
  });
  const witness = validateAuthenticatedDeploymentWitness(checked.forgeInput.body.provenance.witness, {
    trustedKeyIds: top.trustedKeyIds, nowMs: options.nowMs,
  });
  const { request, binding } = materializeSelectedOperation(
    checked, selection.source, selection.operation, clone(top.arguments ?? {}),
    witness.statement.predicate.authenticatedEntry.url,
  );
  const core = {
    schema: 'apc-structured-client-flow-operation-materialization.v1', status: 'materialized',
    selectionSha256: selection.selectionSha256, argumentsSha256: selection.argumentsSha256,
    source: clone(selection.source), operation: binding, targetRequests: 0,
    authority: authority(), catalogProgramByteEquivalenceProved: false,
  };
  return freeze({
    record: { ...core, materializationSha256: digest('APC-STRUCTURED-CLIENT-FLOW-OPERATION-MATERIALIZATION-V1', core) },
    request,
  });
}

export function validateStructuredClientFlowOperationMaterialization(value, input = {}) {
  let actual;
  try { actual = clone(value); } catch {
    fail('structured_materialization_invalid', 'materialization is not inert canonical data');
  }
  const expected = materializeStructuredClientFlowOperationSelection(input);
  if (!same(actual, expected)) {
    fail('structured_materialization_detached', 'materialization differs from the selected current source request');
  }
  return expected;
}
