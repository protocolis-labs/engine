import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { Parser } from 'htmlparser2';

import { analyzeBundle, ComponentAnalysisError } from './analyze.mjs';
import { AttemptJournal } from './attempt-journal.mjs';
import { providerForSession, SessionProviderError } from './session-provider.mjs';

const MAX_ARTIFACTS = 16;
const TOTAL_COMPRESSED_BYTES = 8 * 1024 * 1024;
const TOTAL_DECODED_BYTES = 32 * 1024 * 1024;
const PER_ARTIFACT_COMPRESSED_BYTES = 8 * 1024 * 1024;
const PER_ARTIFACT_DECODED_BYTES = 32 * 1024 * 1024;
const MAX_REDIRECTS = 4;

export class UrlCompilationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'UrlCompilationError';
    this.code = code;
  }
}

const sha256 = value => createHash('sha256').update(value).digest('hex');

function cleanupEvidence(phase, error) {
  return Object.freeze({
    phase,
    code: typeof error?.code === 'string' ? error.code : 'cleanup_failed',
  });
}

function extractScriptReferences(html, baseUrl) {
  const references = [];
  let inlineScript = null;
  let inlineIndex = 0;
  const add = (value, edgeKind) => {
    if (!value) return;
    let resolved;
    try {
      resolved = new URL(value, baseUrl);
    } catch {
      return;
    }
    references.push({ url: resolved.href, edgeKind });
  };
  const parser = new Parser({
    onopentag(name, attributes) {
      const lowerName = name.toLowerCase();
      if (lowerName === 'script' && attributes.src) add(attributes.src, 'html-script');
      else if (lowerName === 'script') inlineScript = [];
      if (lowerName === 'link' && attributes.href) {
        const rel = new Set(String(attributes.rel ?? '').toLowerCase().split(/\s+/u).filter(Boolean));
        const as = String(attributes.as ?? '').toLowerCase();
        if (rel.has('modulepreload') || (rel.has('preload') && as === 'script')) {
          add(attributes.href, rel.has('modulepreload') ? 'module-import' : 'html-script');
        }
      }
    },
    ontext(value) {
      if (inlineScript) inlineScript.push(value);
    },
    onclosetag(name) {
      if (name.toLowerCase() !== 'script' || inlineScript === null) return;
      const source = inlineScript.join('');
      inlineScript = null;
      if (!source.trim()) return;
      inlineIndex += 1;
      references.push({
        url: `${new URL(baseUrl).href}#uwc-inline-script-${inlineIndex}`,
        edgeKind: 'html-inline-script',
        inlineBody: Buffer.from(source, 'utf8'),
      });
    },
  }, { decodeEntities: true, lowerCaseAttributeNames: true, lowerCaseTags: true });
  parser.write(html);
  parser.end();
  return [...new Map(references.map(reference => [reference.url, reference])).values()];
}

function validateCompileInput(url, sessionRef, intent) {
  let entry;
  try {
    entry = new URL(url);
  } catch {
    throw new UrlCompilationError('url_invalid', 'compile URL is invalid');
  }
  if (!sessionRef || typeof sessionRef !== 'string') throw new UrlCompilationError('session_required', 'compile requires an opaque session reference');
  if (!intent || typeof intent !== 'string' || Buffer.byteLength(intent, 'utf8') > 2048) {
    throw new UrlCompilationError('intent_invalid', 'intent must be 1-2048 UTF-8 bytes');
  }
  return entry;
}

function sanitizeAnalysis(report, artifactUrl) {
  return {
    ...report,
    facts: {
      ...report.facts,
      artifact: { ...report.facts.artifact, path: artifactUrl },
      normalization: {
        ...report.facts.normalization,
        modules: report.facts.normalization.modules.map(module => ({ ...module, originalArtifact: artifactUrl })),
      },
    },
  };
}

async function acquireFollowingSameOrigin(provider, request, expectedOrigin) {
  let currentUrl = request.url;
  const redirects = [];
  for (let remaining = MAX_REDIRECTS; remaining >= 0; remaining -= 1) {
    const response = await provider.acquire({ ...request, requestId: randomUUID(), url: currentUrl });
    if (!response.redirect) {
      return { response, redirects: [...redirects, ...(response.redirects ?? [])] };
    }
    if (remaining === 0) throw new UrlCompilationError('redirect_limit_exceeded', 'artifact redirect limit exceeded');
    const next = new URL(response.redirect, currentUrl);
    if (next.origin !== expectedOrigin) {
      throw new UrlCompilationError('cross_origin_redirect_refused', 'conformance compilation refuses cross-origin redirects');
    }
    redirects.push({ from: currentUrl, to: next.href, status: response.status });
    currentUrl = next.href;
  }
  throw new UrlCompilationError('redirect_limit_exceeded', 'artifact redirect limit exceeded');
}

export async function compileUrl(url, {
  sessionRef,
  intent,
  arguments: typedArguments = {},
  provider = null,
  journal = null,
  journalPath = null,
} = {}) {
  const entryUrl = validateCompileInput(url, sessionRef, intent);
  const sessionScheme = new URL(sessionRef).protocol;
  const ownedProvider = provider === null;
  const activeProvider = provider ?? providerForSession(sessionRef);
  const ownedJournal = journal === null;
  const activeJournal = journal ?? new AttemptJournal(journalPath ?? undefined);
  if (!typedArguments || typeof typedArguments !== 'object' || Array.isArray(typedArguments)) {
    throw new UrlCompilationError('arguments_invalid', 'typed arguments must be an object');
  }
  const inputSha256 = sha256(JSON.stringify({
    url: entryUrl.href,
    sessionScheme,
    intent: intent.trim(),
    arguments: typedArguments,
  }));
  const attemptId = activeJournal.start('compile', 'compile_planned', inputSha256);
  const started = performance.now();
  let temporaryRoot = null;
  let endAcquisitionSession = null;
  let primaryError = null;
  try {
    if (typeof activeProvider.beginCompilerAcquisitionSession === 'function') {
      endAcquisitionSession = activeProvider.beginCompilerAcquisitionSession();
      if (endAcquisitionSession !== null && typeof endAcquisitionSession !== 'function') {
        throw new UrlCompilationError(
          'acquisition_session_invalid',
          'session provider returned an invalid compiler acquisition session',
        );
      }
    }
    activeJournal.transition(attemptId, 'acquiring', { entryOrigin: entryUrl.origin });
    const budget = {
      headerMs: 2_000,
      bodyMs: 5_000,
      compressedBytes: PER_ARTIFACT_COMPRESSED_BYTES,
      decodedBytes: PER_ARTIFACT_DECODED_BYTES,
      redirectsRemaining: MAX_REDIRECTS,
    };
    const entryAcquisition = await acquireFollowingSameOrigin(activeProvider, {
      schema: 'uwc-session-acquire-request.v1',
      sessionRef,
      method: 'GET',
      url: entryUrl.href,
      purpose: 'entry',
      evidence: { rootInput: true },
      budget,
    }, entryUrl.origin);
    if (entryAcquisition.response.status !== 200) {
      throw new UrlCompilationError('entry_status_unsupported', `entry returned HTTP ${entryAcquisition.response.status}`);
    }
    const contentType = entryAcquisition.response.headers['content-type']?.toLowerCase() ?? '';
    if (!contentType.includes('text/html')) {
      throw new UrlCompilationError('entry_content_type_invalid', 'entry response is not text/html');
    }
    const scriptReferences = extractScriptReferences(entryAcquisition.response.body.toString('utf8'), entryAcquisition.response.finalUrl);
    if (scriptReferences.length === 0) throw new UrlCompilationError('artifact_graph_empty', 'entry HTML contains no explicit script artifacts');
    if (scriptReferences.length > MAX_ARTIFACTS) throw new UrlCompilationError('artifact_count_exceeded', `entry exposes more than ${MAX_ARTIFACTS} script artifacts`);

    const artifacts = [];
    let compressedBytes = entryAcquisition.response.compressedBytes;
    let decodedBytes = entryAcquisition.response.decodedBytes;
    let credentialAccess = entryAcquisition.response.credentialAccess === true;
    for (const [index, reference] of scriptReferences.entries()) {
      const resolved = new URL(reference.url);
      if (resolved.origin !== entryUrl.origin) {
        throw new UrlCompilationError('cross_origin_artifact_refused', 'conformance compilation admits same-origin artifacts only');
      }
      if (reference.inlineBody) {
        decodedBytes += reference.inlineBody.length;
        if (compressedBytes > TOTAL_COMPRESSED_BYTES || decodedBytes > TOTAL_DECODED_BYTES) {
          throw new UrlCompilationError('acquisition_budget_exceeded', 'aggregate artifact bytes exceeded the compile budget');
        }
        artifacts.push({
          index,
          url: reference.url,
          edgeKind: reference.edgeKind,
          contentType: 'application/javascript; source=inline',
          body: reference.inlineBody,
          bodySha256: sha256(reference.inlineBody),
          compressedBytes: 0,
          decodedBytes: reference.inlineBody.length,
          redirects: [],
          networkRequests: 0,
          locatorExposure: 'public_static',
        });
        continue;
      }
      const acquired = await acquireFollowingSameOrigin(activeProvider, {
        schema: 'uwc-session-acquire-request.v1',
        sessionRef,
        method: 'GET',
        url: resolved.href,
        purpose: 'artifact',
        evidence: {
          rootInput: false,
          parentArtifactSha256: entryAcquisition.response.bodySha256,
          edgeKind: reference.edgeKind,
          sourceByteStart: null,
          sourceByteEnd: null,
        },
        budget,
      }, entryUrl.origin);
      if (acquired.response.status !== 200) {
        throw new UrlCompilationError('artifact_status_unsupported', `artifact ${index + 1} returned HTTP ${acquired.response.status}`);
      }
      compressedBytes += acquired.response.compressedBytes;
      decodedBytes += acquired.response.decodedBytes;
      credentialAccess ||= acquired.response.credentialAccess === true;
      if (compressedBytes > TOTAL_COMPRESSED_BYTES || decodedBytes > TOTAL_DECODED_BYTES) {
        throw new UrlCompilationError('acquisition_budget_exceeded', 'aggregate artifact bytes exceeded the compile budget');
      }
      artifacts.push({
        index,
        url: acquired.response.finalUrl,
        edgeKind: reference.edgeKind,
        contentType: acquired.response.headers['content-type'] ?? null,
        body: acquired.response.body,
        bodySha256: acquired.response.bodySha256,
        compressedBytes: acquired.response.compressedBytes,
        decodedBytes: acquired.response.decodedBytes,
        redirects: acquired.redirects,
        networkRequests: 1,
        locatorExposure: acquired.response.locatorExposure ?? null,
      });
    }

    activeJournal.transition(attemptId, 'analyzing', { artifactCount: artifacts.length });
    temporaryRoot = await mkdtemp(join(tmpdir(), 'uwc-compile-'));
    const analyses = [];
    for (const artifact of artifacts) {
      const file = join(temporaryRoot, `artifact-${String(artifact.index + 1).padStart(3, '0')}.js`);
      await writeFile(file, artifact.body, { flag: 'wx', mode: 0o600 });
      try {
        analyses.push({
          artifactIndex: artifact.index,
          artifactUrl: artifact.url,
          status: 'analyzed',
          report: sanitizeAnalysis(await analyzeBundle(file, { intent: intent.trim() }), artifact.url),
        });
      } catch (error) {
        if (!(error instanceof ComponentAnalysisError)) throw error;
        analyses.push({
          artifactIndex: artifact.index,
          artifactUrl: artifact.url,
          status: 'unsupported',
          reasonCode: error.code,
          message: error.message,
        });
      }
    }
    const selectedAnalyses = analyses.filter(item => item.status === 'analyzed' && item.report.semanticDelta?.selection.status === 'selected');
    const compilationStatus = selectedAnalyses.length === 1 ? 'partial' : 'unsupported';
    const selection = selectedAnalyses.length === 1
      ? {
          status: 'selected_static_candidate',
          artifactIndex: selectedAnalyses[0].artifactIndex,
          candidateId: selectedAnalyses[0].report.semanticDelta.selection.candidateId,
        }
      : {
          status: selectedAnalyses.length === 0 ? 'no_selected_candidate' : 'cross_artifact_ambiguous',
          artifactIndex: null,
          candidateId: null,
        };
    activeJournal.transition(attemptId, compilationStatus === 'partial' ? 'compiled_partial' : 'unsupported', {
      selectedCandidates: selectedAnalyses.length,
    });
    const publicArtifacts = artifacts.map(({ body, ...artifact }) => artifact);
    const hashInput = {
      input: {
        url: entryUrl.href,
        sessionScopeId: entryAcquisition.response.sessionScopeId,
        intent: intent.trim(),
        arguments: typedArguments,
      },
      acquisition: {
        entrySha256: entryAcquisition.response.bodySha256,
        artifacts: publicArtifacts.map(artifact => ({ url: artifact.url, edgeKind: artifact.edgeKind, bodySha256: artifact.bodySha256 })),
      },
      analyses: analyses.map(item => ({
        artifactUrl: item.artifactUrl,
        status: item.status,
        factSha256: item.report?.factSha256 ?? null,
        reasonCode: item.reasonCode ?? null,
      })),
      selection,
    };
    return {
      schema: 'uwc-url-compilation.v1',
      product: 'Application Protocol Compiler',
      cli: 'apc',
      maturity: 'research-preview',
      status: compilationStatus,
      compilationSha256: sha256(JSON.stringify(hashInput)),
      durationMs: Number((performance.now() - started).toFixed(3)),
      attemptId,
      input: {
        url: entryUrl.href,
        sessionScheme: new URL(sessionRef).protocol,
        sessionScopeId: entryAcquisition.response.sessionScopeId,
        intent: intent.trim(),
        arguments: typedArguments,
      },
      acquisition: {
        provider: activeProvider.providerName ?? 'credential_free_loopback_conformance',
        requestCount: 1 + entryAcquisition.redirects.length
          + artifacts.reduce((sum, artifact) => sum + artifact.networkRequests + artifact.redirects.length, 0),
        compressedBytes,
        decodedBytes,
        entry: {
          url: entryAcquisition.response.finalUrl,
          bodySha256: entryAcquisition.response.bodySha256,
          redirects: entryAcquisition.redirects,
          locatorExposure: entryAcquisition.response.locatorExposure ?? null,
        },
        artifacts: publicArtifacts,
      },
      analyses,
      selection,
      dispatched: false,
      targetCodeExecuted: false,
      credentialAccess,
      productionEffectAuthority: false,
      executableCapability: false,
      unresolved: [
        ...(credentialAccess ? [] : ['uwc_owned_authenticated_session']),
        'independently_authored_authenticated_holdout',
        ...(Object.keys(typedArguments).length > 0 ? ['typed_argument_binding_into_static_candidate'] : []),
        'capability_lowering_and_runtime_translation_validation',
        'production_effect_authority',
      ],
      claimBoundary: credentialAccess
        ? 'Rendererless authenticated GET-only acquisition plus bounded static analysis. Session cookies remained inside the provider; no application operation was dispatched and no executable capability was emitted.'
        : sessionScheme === 'public-session:'
          ? 'Evidence-linked credential-free public HTTPS URL acquisition plus bounded static analysis only. No application operation was dispatched and no executable capability was emitted.'
          : 'Evidence-linked loopback URL acquisition plus bounded static analysis only. No application operation was dispatched and no executable capability was emitted.',
    };
  } catch (error) {
    try {
      const current = activeJournal.read(attemptId);
      if (current && !new Set(['compiled_partial', 'unsupported', 'failed']).has(current.phase)) {
        activeJournal.transition(attemptId, 'failed', { reasonCode: error.code ?? 'internal_error' });
      }
    } catch {}
    primaryError = error instanceof UrlCompilationError || error instanceof SessionProviderError
      ? error
      : new UrlCompilationError('url_compilation_failed', error.message);
    throw primaryError;
  } finally {
    const cleanupFailures = [];
    try {
      if (endAcquisitionSession) await endAcquisitionSession();
    } catch (error) {
      cleanupFailures.push(cleanupEvidence('acquisition_session', error));
    } finally {
      try {
        if (temporaryRoot && resolve(temporaryRoot).startsWith(resolve(tmpdir(), 'uwc-compile-'))) {
          await rm(temporaryRoot, { recursive: true, force: true });
        }
      } catch (error) {
        cleanupFailures.push(cleanupEvidence('scratch_directory', error));
      } finally {
        try {
          if (ownedProvider) await activeProvider.close();
        } catch (error) {
          cleanupFailures.push(cleanupEvidence('provider', error));
        } finally {
          try {
            if (ownedJournal) activeJournal.close();
          } catch (error) {
            cleanupFailures.push(cleanupEvidence('journal', error));
          }
        }
      }
    }
    if (cleanupFailures.length > 0) {
      const cleanup = Object.freeze({
        schema: 'uwc-compile-cleanup.v1',
        failures: Object.freeze(cleanupFailures),
      });
      if (primaryError) {
        Object.defineProperty(primaryError, 'cleanup', {
          value: cleanup,
          enumerable: false,
        });
      } else {
        const error = new UrlCompilationError(
          'acquisition_session_cleanup_failed',
          'compiler cleanup failed after acquisition',
        );
        Object.defineProperty(error, 'cleanup', { value: cleanup, enumerable: false });
        throw error;
      }
    }
  }
}
