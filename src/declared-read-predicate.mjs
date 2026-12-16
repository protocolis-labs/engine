// REQUEST33: a readback predicate declared with the request, not found in source ([C002]: "a readback's identity and
// state fields equal declared values"). The record commits to the clause paths and a digest of the values; the values
// stay execution-local. It grants nothing: it is what the after-read is judged by.
import { createHash } from 'node:crypto';

import { canonicalJson } from './canonical-json.mjs';
import { decodeBoundedSourceJsonResponseBody } from './source-json-response-program.mjs';
import { SourceReadPredicateProgramError } from './source-read-predicate-program.mjs';
import { evaluateRequestClauses } from './pure/request-contract.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const SCHEMA = 'apc-declared-read-predicate.v1';

/** Commits to a request contract, declared values included, without holding them. */
export function requestContractDigest(contract) {
  return sha256(`APC-REQUEST-CONTRACT-V1\0${canonicalJson(contract)}`);
}
function programFor(clauses) {
  const core = { schema: SCHEMA, paths: clauses.map(clause => clause.path), valuesSha256: sha256(canonicalJson(clauses)) };
  return { ...core, programSha256: sha256(`APC-DECLARED-READ-PREDICATE-V1\0${canonicalJson(core)}`) };
}
export function compileDeclaredReadPredicate({ clauses, read }) {
  const program = programFor(clauses);
  const core = { schema: `${SCHEMA}.record`, selectionSha256: read.selection.selectionSha256, argumentsSha256: read.selection.argumentsSha256,
    requestProgramRecordSha256: read.requestProgram.record.recordSha256, predicateProgramSha256: program.programSha256,
    verificationScope: 'declared_fields_on_read_response', authority: { dispatchAuthority: false, verificationAuthority: false, warmInstallationAuthority: false } };
  return Object.freeze({ record: { ...core, recordSha256: sha256(`APC-DECLARED-READ-PREDICATE-RECORD-V1\0${canonicalJson(core)}`) }, program });
}
/** The bundle must commit to exactly these clauses; a re-digested program is not a substitute. */
export function validateDeclaredReadPredicate(bundle, clauses) {
  if (canonicalJson(bundle?.program ?? null) !== canonicalJson(programFor(clauses))) {
    throw new SourceReadPredicateProgramError('declared_read_predicate_detached', 'declared predicate differs from its clauses');
  }
  return bundle;
}
export function evaluateDeclaredReadPredicate(program, { clauses, body }) {
  let parsed;
  try { parsed = decodeBoundedSourceJsonResponseBody(body).value; } catch (error) {
    throw new SourceReadPredicateProgramError('declared_read_predicate_body_invalid', error.message);
  }
  const verdict = evaluateRequestClauses(clauses, parsed);
  return Object.freeze({ sourceDeclaredPredicateSatisfied: verdict.satisfied, responseBodySha256: sha256(body), responseBytes: body.length, programSha256: program.programSha256 });
}
