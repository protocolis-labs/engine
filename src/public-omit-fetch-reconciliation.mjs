import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');

export function compilePublicOmitFetchContractReconciliation(program) {
  const contract = program?.requestSemantics?.fetchContract;
  if (!contract || typeof contract !== 'object' || Array.isArray(contract)) return null;
  const requestInitKeys = contract.requestInitKeys;
  const allowedInitKeys = new Set(['body', 'credentials', 'method']);
  if (contract.credentialsMode !== 'omit'
    || contract.credentialsDerivation !== 'explicit_literal'
    || contract.methodDerivation !== 'explicit_literal'
    || !Array.isArray(requestInitKeys)
    || !requestInitKeys.includes('credentials')
    || !requestInitKeys.includes('method')
    || requestInitKeys.some(key => !allowedInitKeys.has(key))) {
    return null;
  }
  const core = {
    schema: 'apc-client-flow-public-omit-fetch-reconciliation.v1',
    status: 'authority_free_browser_contract_refined_to_direct_transport',
    credentialsMode: 'omit',
    methodDerivation: 'explicit_literal',
    requestInitKeys: [...requestInitKeys].sort(),
    browserMode: contract.requestMode,
    browserReferrer: contract.referrer,
    browserReferrerPolicy: contract.referrerPolicy,
    directTransportAddsCookies: false,
    directTransportAddsCredentials: false,
    implicitBrowserHeadersReproduced: false,
    exactHttpRequestShapeStillRequired: true,
    securityPhaseJoinRequired: true,
  };
  return {
    ...core,
    reconciliationSha256: sha256(
      `APC-CLIENT-FLOW-PUBLIC-OMIT-FETCH-RECONCILIATION-V1\0${canonicalJson(core)}`,
    ),
  };
}
