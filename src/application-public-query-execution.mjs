import { createHash, randomUUID } from 'node:crypto';

import { validateApplicationFetchContract } from './application-ambient-session-transport.mjs';
import {
  evaluateApplicationQueryOutputs,
  validateApplicationPublicQueryPlan,
} from './application-public-query-plan.mjs';
import { signCapability } from './capability-artifact.mjs';
import { canonicalJson } from './canonical-json.mjs';
import { executeCompiledPublicQuery } from './public-protocol-execution.mjs';
import { compileSameOriginFetchEnvelope, PublicHttpsClient } from './public-interaction.mjs';

const MAX_REQUEST_BYTES = 256 * 1024;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const SHA256_HEX = /^[a-f0-9]{64}$/u;

const sha256 = value => createHash('sha256').update(value).digest('hex');
const digest = value => sha256(canonicalJson(value));

export class ApplicationPublicQueryExecutionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApplicationPublicQueryExecutionError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ApplicationPublicQueryExecutionError(code, message);
}

function exactHttpsOrigin(value, field) {
  let url;
  try {
    url = new URL(value);
  } catch {
    fail('application_query_url_invalid', `${field} is invalid`);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    fail('application_query_url_invalid', `${field} must be credential-free HTTPS without a fragment`);
  }
  return url;
}

function sourceFetchContract(flow) {
  let source;
  try {
    source = validateApplicationFetchContract(flow.fetchContract, { method: 'POST' });
  } catch (error) {
    fail('application_query_fetch_contract_unsupported', `source Fetch contract is unsupported: ${error.message}`);
  }
  const expectedInitKeys = ['body', 'headers', 'method'];
  if (source.credentialsDerivation !== 'default' || source.credentialsMode !== 'same-origin'
    || source.requestModeDerivation !== 'default' || source.requestMode !== 'cors'
    || source.referrerDerivation !== 'default' || source.referrer !== 'client'
    || source.referrerPolicyDerivation !== 'default' || source.referrerPolicy !== 'inherit'
    || Object.hasOwn(source, 'cacheMode') || Object.hasOwn(source, 'cacheDerivation')
    || canonicalJson(source.requestInitKeys) !== canonicalJson(expectedInitKeys)) {
    fail(
      'application_query_fetch_contract_unsupported',
      'source Fetch init contains semantics that the public JSON transport cannot represent',
    );
  }
  return {
    schema: 'apc-source-fetch-contract.v1',
    credentialsMode: 'same-origin',
    requestMode: 'cors',
    referrer: 'client',
    referrerPolicy: 'inherit',
    unsupportedInitKeys: [],
  };
}

function exactJsonHeaders(template) {
  const fields = template?.headers?.kind === 'object' ? template.headers.fields : null;
  if (!Array.isArray(fields) || fields.length !== 1 || typeof fields[0]?.key !== 'string'
    || fields[0].key.toLowerCase() !== 'content-type'
    || fields[0].value?.kind !== 'literal'
    || String(fields[0].value.value).trim().toLowerCase() !== 'application/json') {
    fail('application_query_headers_unsupported', 'source JSON POST headers are not exactly Content-Type: application/json');
  }
  return { 'content-type': 'application/json' };
}

function materializeBody(template, argumentsByName) {
  if (template?.schema !== 'apc-application-request-template.v1' || template.bodyEncoding !== 'json'
    || template.body?.kind !== 'object' || !Array.isArray(template.body.fields)
    || template.body.fields.length === 0 || template.body.fields.length > 16) {
    fail('application_query_request_template_invalid', 'source request template is not one bounded JSON object');
  }
  const body = Object.create(null);
  const seen = new Set();
  for (const field of template.body.fields) {
    if (!field || typeof field.key !== 'string' || field.key.length === 0
      || Buffer.byteLength(field.key, 'utf8') > 256 || seen.has(field.key)) {
      fail('application_query_request_template_invalid', 'source request template has an invalid JSON field');
    }
    seen.add(field.key);
    if (field.value?.kind === 'literal') body[field.key] = field.value.value;
    else if (field.value?.kind === 'argument'
      && typeof field.value.name === 'string' && Object.hasOwn(argumentsByName, field.value.name)) {
      body[field.key] = argumentsByName[field.value.name];
    } else {
      fail('application_query_request_template_invalid', 'source request template has an unresolved JSON value');
    }
  }
  const bodyUtf8 = JSON.stringify(body);
  const bodyBytes = Buffer.from(bodyUtf8, 'utf8');
  if (bodyBytes.length === 0 || bodyBytes.length > MAX_REQUEST_BYTES) {
    fail('application_query_body_invalid', 'materialized JSON request exceeds its byte budget');
  }
  return { bodyUtf8, bodyBytes };
}

function outputProjections(flow) {
  if (!Array.isArray(flow.renderedOutputs) || flow.renderedOutputs.length === 0 || flow.renderedOutputs.length > 32) {
    fail('application_query_output_projection_invalid', 'source flow has no bounded rendered outputs');
  }
  const paths = flow.renderedOutputs.map(output => {
    if (output?.expression?.kind === 'body_property') return [output.expression.bodyKey];
    if (output?.expression?.kind === 'body_path') return output.expression.path;
    return null;
  });
  if (paths.some(path => !Array.isArray(path) || path.length < 1 || path.length > 8
    || path.some(key => typeof key !== 'string' || !key || Buffer.byteLength(key, 'utf8') > 256
      || ['__proto__', 'prototype', 'constructor'].includes(key)))
    || new Set(paths.map(path => canonicalJson(path))).size !== paths.length) {
    fail('application_query_output_projection_invalid', 'source rendered outputs do not provide distinct exact response paths');
  }
  const legacy = flow.renderedOutputs.every(output => output.expression.kind === 'body_property');
  return legacy
    ? { projectionEncoding: 'own_string_key', projections: paths.map(path => path[0]) }
    : { projectionEncoding: 'own_string_path', projections: paths };
}

function sourceEvidence({ plan, candidate, artifactSetSha256, intent }) {
  const value = {
    planDigest: plan.planDigest,
    intentSha256: sha256(intent),
    candidateDigest: candidate.candidateDigest,
    artifactSetSha256,
    flowDigest: candidate.flow.flowDigest,
    presentationDigest: digest(candidate.presentation),
    inputBindingDigest: digest(plan.inputBinding),
    outputSelectionDigest: digest(plan.outputSelection),
    entry: {
      url: candidate.entry.url,
      bodySha256: candidate.entry.bodySha256,
      responseReferrerPolicy: candidate.entry.responseReferrerPolicy,
    },
    source: { url: candidate.source.url, bodySha256: candidate.source.bodySha256 },
    qualification: 'current_source_translation_not_application_truth',
  };
  return { ...value, sourceEvidenceDigest: digest(value) };
}

async function prepareApplicationPublicQuery({
  plan,
  intent,
  sourceArtifacts,
  artifactSetSha256,
  client,
  signer,
  now,
}) {
  if (!signer?.keyId || !Number.isInteger(signer.generation)) {
    fail('application_query_signer_invalid', 'application public-query signer is invalid');
  }
  if (now !== undefined && (!Number.isFinite(now) || now < 0)) {
    fail('application_query_clock_invalid', 'application public-query clock is invalid');
  }
  if (!SHA256_HEX.test(artifactSetSha256 ?? '')) {
    fail('application_query_artifact_set_invalid', 'application artifact-set digest is invalid');
  }
  let validated;
  try {
    validated = validateApplicationPublicQueryPlan({ plan, intent, sourceArtifacts, artifactSetSha256 });
  } catch (error) {
    fail(error.code ?? 'application_query_plan_invalid', error.message);
  }
  const entry = exactHttpsOrigin(validated.candidate.entry.url, 'entry URL');
  const target = exactHttpsOrigin(validated.candidate.targetUrl, 'source target URL');
  if (target.origin !== entry.origin) {
    fail('application_query_destination_invalid', 'application public-query target is not same-origin');
  }
  const headers = exactJsonHeaders(validated.candidate.flow.requestTemplate);
  const sourceContract = sourceFetchContract(validated.candidate.flow);
  const { bodyUtf8, bodyBytes } = materializeBody(validated.candidate.flow.requestTemplate, validated.arguments);
  const activeClient = client ?? new PublicHttpsClient();
  if (typeof activeClient.describeSameOriginRequestContext !== 'function' || typeof activeClient.postJson !== 'function') {
    fail('application_query_client_invalid', 'application public-query requires the mediated public JSON transport');
  }
  if (activeClient.credentialAccess === true) {
    fail('application_query_credential_access_refused', 'application public-query refuses credential-bearing transport');
  }
  let fetchContext;
  try {
    fetchContext = await activeClient.describeSameOriginRequestContext({
      entryUrl: entry.href,
      targetUrl: target.href,
      sourceFetchContract: sourceContract,
      responseReferrerPolicy: validated.candidate.entry.responseReferrerPolicy,
    });
  } catch (error) {
    fail(error.code ?? 'application_query_fetch_context_invalid', error.message);
  }
  if (!fetchContext || !SHA256_HEX.test(fetchContext.contextSha256 ?? '')) {
    fail('application_query_fetch_context_invalid', 'application public-query Fetch context is invalid');
  }
  let expectedFetchContext;
  try {
    expectedFetchContext = compileSameOriginFetchEnvelope({
      entryUrl: entry.href,
      targetUrl: target.href,
      sourceFetchContract: sourceContract,
      responseReferrerPolicy: validated.candidate.entry.responseReferrerPolicy,
      anonymousCookieCount: fetchContext.anonymousCookieState?.count,
      anonymousCookieHeaderSha256: fetchContext.anonymousCookieState?.headerSha256,
    });
  } catch (error) {
    fail(error.code ?? 'application_query_fetch_context_invalid', error.message);
  }
  if (canonicalJson(fetchContext) !== canonicalJson(expectedFetchContext)) {
    fail('application_query_fetch_context_binding_invalid', 'returned Fetch context is detached from current source semantics');
  }
  const request = {
    method: 'POST',
    url: target.href,
    headers,
    bodyUtf8,
    bodySha256: sha256(bodyBytes),
    bodyBytes: bodyBytes.length,
    fetchContext,
  };
  request.requestDigest = digest(request);
  const evidence = sourceEvidence({ plan, candidate: validated.candidate, artifactSetSha256, intent });
  const publicScopeId = `public_anonymous_sha256:${sha256(entry.origin)}`;
  const authorizationInstanceId = randomUUID();
  const projection = outputProjections(validated.candidate.flow);
  const body = {
    schema: 'uwc-capability-body.v1',
    compilerVersion: '0.8.0',
    securityPolicyVersion: 'r43f15-application-public-query-v1',
    capabilityClass: 'public_query',
    origin: entry.origin,
    sessionScopeId: publicScopeId,
    artifactDigest: artifactSetSha256,
    candidateDigest: plan.planDigest,
    issuedAtGeneration: signer.generation,
    authorizationInstanceId,
    operationGraph: {
      schema: 'apc-public-query-operation.v1',
      operations: [{
        id: `application-public-query:${plan.planDigest.slice(0, 32)}`,
        index: 0,
        role: 'public_query',
        ...request,
        maximumResponseBytes: MAX_RESPONSE_BYTES,
      }],
    },
    effectModel: {
      classification: 'public_query_post',
      httpMethodSafety: 'unsafe_by_method',
      applicationMutationProved: false,
      manualApprovalRequired: true,
      automaticRedispatch: false,
      externalConsequenceAuthority: false,
    },
    verifierPlan: {
      status: 'returned_representation',
      decoder: 'json',
      projectionEncoding: projection.projectionEncoding,
      projectionValueType: 'string',
      projections: projection.projections,
      successStatusMinimum: 200,
      successStatusMaximum: 299,
      requestDigestBound: true,
      bodyDigestVerified: true,
      redirectsRefused: true,
      applicationTruthProved: false,
    },
    provenance: {
      schema: 'apc-application-public-query-evidence.v1',
      entryUrl: evidence.entry.url,
      entrySha256: evidence.entry.bodySha256,
      sourceEvidence: {
        planDigest: evidence.planDigest,
        intentSha256: evidence.intentSha256,
        candidateDigest: evidence.candidateDigest,
        artifactSetSha256: evidence.artifactSetSha256,
        flowDigest: evidence.flowDigest,
        presentationDigest: evidence.presentationDigest,
        inputBindingDigest: evidence.inputBindingDigest,
        outputSelectionDigest: evidence.outputSelectionDigest,
        entry: evidence.entry,
        source: evidence.source,
        qualification: evidence.qualification,
      },
      sourceEvidenceDigest: evidence.sourceEvidenceDigest,
      argumentConstraints: validated.constraints,
      argumentConstraintDigest: digest(validated.constraints),
    },
    invalidationKeys: {
      origin: entry.origin,
      artifactDigest: artifactSetSha256,
      candidateDigest: plan.planDigest,
      authorizationInstanceId,
      fetchContextSha256: fetchContext.contextSha256,
      sourceEvidenceDigest: evidence.sourceEvidenceDigest,
      securityPolicyVersion: 'r43f15-application-public-query-v1',
    },
  };
  let capability;
  try {
    capability = signCapability(body, signer);
  } catch (error) {
    fail(error.code ?? 'application_query_capability_invalid', error.message);
  }
  const compiled = {
    capability,
    request,
    bodyBytes,
    publicScopeId,
    approvalSha256: digest({
      capabilityId: capability.capabilityId,
      requestDigest: request.requestDigest,
      sourceEvidenceDigest: evidence.sourceEvidenceDigest,
      decision: 'approved_exact_application_public_query',
    }),
  };
  return {
    compiled,
    evaluationPlan: {
      candidate: validated.candidate,
      outputSelection: validated.outputSelection,
    },
    activeClient,
  };
}

export async function compileApplicationPublicQueryCapability(options = {}) {
  return (await prepareApplicationPublicQuery(options)).compiled;
}

export async function executeApplicationPublicQuery(options = {}) {
  const prepared = await prepareApplicationPublicQuery(options);
  let receipt;
  try {
    receipt = await executeCompiledPublicQuery({
      compiled: prepared.compiled,
      approved: options.approved === true,
      client: prepared.activeClient,
      journal: options.journal ?? null,
      journalPath: options.journalPath ?? null,
      signer: options.signer,
    });
  } catch (error) {
    if (error?.code !== 'public_query_approval_required') throw error;
    return {
      schema: 'apc-application-public-query-execution.v1',
      status: 'approval_required',
      reasonCode: error.code,
      capability: prepared.compiled.capability,
      requestDigest: prepared.compiled.request.requestDigest,
      authorizationInstanceId: prepared.compiled.capability.body.authorizationInstanceId,
      dispatchCount: 0,
      automaticRedispatch: false,
    };
  }
  const applicationReceipt = {
    ...receipt,
    authorizationInstanceId: prepared.compiled.capability.body.authorizationInstanceId,
  };
  if (applicationReceipt.status !== 'verified_public_query') return applicationReceipt;
  let sourceOutput;
  try {
    sourceOutput = evaluateApplicationQueryOutputs({ plan: prepared.evaluationPlan, responseBody: applicationReceipt.result });
  } catch (error) {
    return {
      ...applicationReceipt,
      status: 'verification_failed',
      reasonCode: error.code ?? 'application_query_output_evaluation_failed',
      sourceOutput: null,
      verificationBoundary: 'The exact signed public-query POST returned a verified representation, but its current source-derived output expression could not be evaluated. No retry is permitted.',
    };
  }
  return { ...applicationReceipt, sourceOutput };
}
