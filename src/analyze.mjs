import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { recoverSemanticDelta } from './semantic-delta.mjs';
import { recoverRuntimeDemand, RuntimeDemandError } from './runtime-demand.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(here, '..');
const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;
const MAX_COMPONENT_OUTPUT_BYTES = 8 * 1024 * 1024;
const MAX_NORMALIZED_BYTES = 32 * 1024 * 1024;
const MAX_MODULES = 10_000;
const COMPONENT_TIMEOUT_MS = 30_000;
const sandboxProfile = '(version 1)\n(allow default)\n(deny network*)\n';
const ANALYSIS_MATURITY = ['research', 'pre', 'view'].join('-');

class ComponentAnalysisError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ComponentAnalysisError';
    this.code = code;
  }
}

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function readJson(file) {
  return JSON.parse(await readFile(file, 'utf8'));
}

function platformWakaruPackage() {
  const packages = {
    'darwin-arm64': '@wakaru/cli-darwin-arm64/wakaru',
    'linux-arm64': '@wakaru/cli-linux-arm64/wakaru',
    'linux-x64': '@wakaru/cli-linux-x64/wakaru',
    'win32-x64': '@wakaru/cli-win32-x64/wakaru.exe',
  };
  return packages[`${process.platform}-${process.arch}`] ?? null;
}

export async function componentInventory() {
  const result = {
    wakaru: { available: false, version: null, license: null, executable: null },
    jelly: { available: false, version: null, license: null, executable: null },
  };
  try {
    const packagePath = require.resolve('@wakaru/cli/package.json');
    const metadata = await readJson(packagePath);
    const executableName = platformWakaruPackage();
    if (executableName) {
      result.wakaru = {
        available: true,
        version: metadata.version ?? null,
        license: metadata.license ?? null,
        executable: require.resolve(executableName),
      };
    }
  } catch {}
  try {
    const packagePath = require.resolve('@cs-au-dk/jelly/package.json');
    const metadata = await readJson(packagePath);
    result.jelly = {
      available: true,
      version: metadata.version ?? null,
      license: metadata.license ?? null,
      executable: path.join(path.dirname(packagePath), 'lib', 'main.js'),
    };
  } catch {}
  return result;
}

function runOffline(command, args, options) {
  const useSeatbelt = process.platform === 'darwin';
  const actualCommand = useSeatbelt ? '/usr/bin/sandbox-exec' : command;
  const actualArgs = useSeatbelt ? ['-p', sandboxProfile, command, ...args] : args;
  const run = spawnSync(actualCommand, actualArgs, {
    cwd: options.cwd,
    encoding: 'utf8',
    timeout: COMPONENT_TIMEOUT_MS,
    maxBuffer: MAX_COMPONENT_OUTPUT_BYTES,
    env: {
      PATH: '/usr/bin:/bin',
      LANG: 'C.UTF-8',
      TMPDIR: options.temporaryRoot,
      NODE_OPTIONS: '--max-old-space-size=512',
    },
  });
  if (run.status !== 0 || run.error) {
    const reason = run.error?.message ?? (run.stderr || run.stdout || `exit ${run.status}`).trim();
    throw new ComponentAnalysisError(options.errorCode, `${options.label} failed: ${reason.slice(-4000)}`);
  }
  return {
    networkDeniedByOs: useSeatbelt,
    sandboxProfileSha256: useSeatbelt ? sha256(sandboxProfile) : null,
    stdoutSha256: sha256(run.stdout ?? ''),
    stderrSha256: sha256(run.stderr ?? ''),
  };
}

function parseLocation(encoded, files) {
  const values = String(encoded).split(':').map(Number);
  if (values.length !== 5 || values.some(value => !Number.isInteger(value) || value < 0)) {
    return { encoded, normalizedFile: null, start: null, end: null };
  }
  const [fileIndex, startLine, startColumn, endLine, endColumn] = values;
  return {
    encoded,
    normalizedFile: files[fileIndex] ?? null,
    start: { line: startLine, column: startColumn },
    end: { line: endLine, column: endColumn },
  };
}

function normalizeCallGraph(graph) {
  const files = Array.isArray(graph.files) ? graph.files : [];
  const nodes = (record, kind) => Object.entries(record ?? {})
    .map(([id, location]) => ({ id: Number(id), kind, ...parseLocation(location, files) }))
    .sort((left, right) => left.id - right.id);
  const edges = (items, kind) => (items ?? [])
    .map(([source, target]) => ({ kind, source, target }))
    .sort((left, right) => left.source - right.source || left.target - right.target);
  return {
    entries: Array.isArray(graph.entries) ? [...graph.entries].sort() : [],
    files: [...files],
    functions: nodes(graph.functions, 'function'),
    calls: nodes(graph.calls, 'call'),
    edges: [
      ...edges(graph.fun2fun, 'function_to_function'),
      ...edges(graph.call2fun, 'call_to_function'),
    ],
  };
}

function normalizeDiagnostics(diagnostics) {
  const keys = [
    'packages',
    'modules',
    'functions',
    'functionToFunctionEdges',
    'callToFunctionEdges',
    'aborted',
    'timeout',
    'errors',
    'warnings',
    'totalCallSites',
    'callsWithUniqueCallee',
    'callsWithMultipleCallees',
    'callsWithNoCallee',
    'nativeOnlyCalls',
    'externalOnlyCalls',
    'nativeOrExternalCalls',
    'unhandledDynamicPropertyWrites',
    'unhandledDynamicPropertyReads',
  ];
  return Object.fromEntries(keys.map(key => [key, diagnostics[key] ?? null]));
}

function validateTemporaryRoot(temporaryRoot) {
  const expectedParent = path.resolve(os.tmpdir());
  const resolved = path.resolve(temporaryRoot);
  return path.dirname(resolved) === expectedParent && path.basename(resolved).startsWith('uwc-analyze-');
}

export async function analyzeBundle(bundleFile, { entry = null, intent = null, includeRuntimeDemand = false } = {}) {
  const absoluteBundle = path.resolve(bundleFile);
  let metadata;
  try {
    metadata = await stat(absoluteBundle);
  } catch {
    throw new ComponentAnalysisError('bundle_unreadable', `bundle is not readable: ${absoluteBundle}`);
  }
  if (!metadata.isFile() || metadata.size <= 0 || metadata.size > MAX_BUNDLE_BYTES) {
    throw new ComponentAnalysisError('bundle_size_invalid', `bundle must be a regular file of 1-${MAX_BUNDLE_BYTES} bytes`);
  }
  if (entry && (entry !== path.basename(entry) || !entry.endsWith('.js'))) {
    throw new ComponentAnalysisError('entry_invalid', 'entry must be one normalized JavaScript filename, such as module-17.js');
  }
  if (intent !== null && (typeof intent !== 'string' || intent.trim().length === 0 || Buffer.byteLength(intent, 'utf8') > 2048)) {
    throw new ComponentAnalysisError('intent_invalid', 'intent must be a non-empty UTF-8 string of at most 2048 bytes');
  }

  const components = await componentInventory();
  if (!components.wakaru.available || components.wakaru.version !== '1.8.0') {
    throw new ComponentAnalysisError('component_unavailable', 'exact Wakaru 1.8.0 platform binary is unavailable');
  }
  if (!components.jelly.available || components.jelly.version !== '0.13.0') {
    throw new ComponentAnalysisError('component_unavailable', 'exact Jelly 0.13.0 CLI is unavailable');
  }

  const bundleBytes = await readFile(absoluteBundle);
  const started = performance.now();
  const temporaryRoot = await mkdtemp(path.join(os.tmpdir(), 'uwc-analyze-'));
  if (!validateTemporaryRoot(temporaryRoot)) {
    throw new ComponentAnalysisError('temporary_boundary_invalid', 'temporary analysis boundary was not created under the expected parent');
  }
  try {
    const unpackedRoot = path.join(temporaryRoot, 'unpacked');
    const wakaruRun = runOffline(components.wakaru.executable, [
      absoluteBundle,
      '--unpack=strict',
      '--raw',
      '--provenance',
      '--output',
      unpackedRoot,
    ], {
      cwd: projectRoot,
      temporaryRoot,
      label: 'Wakaru',
      errorCode: 'bundle_normalization_failed',
    });

    const moduleFiles = (await readdir(unpackedRoot)).filter(file => file.endsWith('.js')).sort();
    if (moduleFiles.length === 0 || moduleFiles.length > MAX_MODULES) {
      throw new ComponentAnalysisError('module_count_invalid', `normalizer emitted ${moduleFiles.length} JavaScript modules`);
    }
    if (entry && !moduleFiles.includes(entry)) {
      throw new ComponentAnalysisError('entry_not_found', `normalized entry does not exist: ${entry}`);
    }
    const normalizedSizes = await Promise.all(moduleFiles.map(file => stat(path.join(unpackedRoot, file))));
    const normalizedBytes = normalizedSizes.reduce((total, value) => total + value.size, 0);
    if (normalizedSizes.some(value => !value.isFile() || value.size <= 0 || value.size > MAX_BUNDLE_BYTES)
      || normalizedBytes > MAX_NORMALIZED_BYTES) {
      throw new ComponentAnalysisError('normalized_size_invalid', `normalized modules exceed the ${MAX_NORMALIZED_BYTES}-byte aggregate boundary`);
    }

    const callgraphPath = path.join(temporaryRoot, 'callgraph.json');
    const diagnosticsPath = path.join(temporaryRoot, 'diagnostics.json');
    const tokensPath = path.join(temporaryRoot, 'tokens.json');
    const entries = entry ? [entry] : moduleFiles;
    const jellyRun = runOffline(process.execPath, [
      components.jelly.executable,
      '--basedir',
      unpackedRoot,
      '--timeout',
      '10',
      '--max-file-size',
      String(MAX_BUNDLE_BYTES),
      '--callgraph-json',
      callgraphPath,
      '--tokens-json',
      tokensPath,
      '--diagnostics-json',
      diagnosticsPath,
      '--no-tty',
      '--no-print-progress',
      ...entries.map(file => path.join(unpackedRoot, file)),
    ], {
      cwd: unpackedRoot,
      temporaryRoot,
      label: 'Jelly',
      errorCode: 'graph_analysis_failed',
    });

    const [provenance, callgraph, diagnostics, tokensBytes] = await Promise.all([
      readJson(path.join(unpackedRoot, 'provenance.json')),
      readJson(callgraphPath),
      readJson(diagnosticsPath),
      readFile(tokensPath),
    ]);
    const modules = Object.entries(provenance.modules ?? {})
      .map(([normalizedFile, value]) => ({
        normalizedFile,
        originalArtifact: absoluteBundle,
        originalRanges: value.ranges ?? [],
        extraction: value.extraction ?? null,
      }))
      .sort((left, right) => left.normalizedFile.localeCompare(right.normalizedFile));
    let semanticDelta = null;
    if (intent !== null) {
      try {
        semanticDelta = await recoverSemanticDelta({
          unpackedRoot,
          moduleFiles,
          provenance,
          bundleBytes,
          intent: intent.trim(),
        });
      } catch (error) {
        throw new ComponentAnalysisError('semantic_analysis_failed', `bounded semantic analysis failed: ${error.message}`);
      }
    }
    let runtimeDemand = null;
    if (includeRuntimeDemand) {
      try {
        runtimeDemand = await recoverRuntimeDemand({ unpackedRoot, moduleFiles, provenance });
      } catch (error) {
        if (error instanceof RuntimeDemandError) {
          throw new ComponentAnalysisError(error.code, error.message);
        }
        throw new ComponentAnalysisError('runtime_demand_failed', `runtime-demand analysis failed: ${error.message}`);
      }
    }
    const facts = {
      artifact: { path: absoluteBundle, bytes: metadata.size, sha256: sha256(bundleBytes) },
      normalization: {
        format: provenance.format ?? null,
        strategy: provenance.strategy ?? null,
        modules,
      },
      entry: {
        supplied: entry,
        basis: entry ? 'caller_supplied_research_hint' : 'all_normalized_modules',
      },
      callGraph: normalizeCallGraph(callgraph),
      diagnostics: normalizeDiagnostics(diagnostics),
    };
    const hashableFacts = {
      ...facts,
      artifact: { bytes: facts.artifact.bytes, sha256: facts.artifact.sha256 },
      normalization: {
        ...facts.normalization,
        modules: facts.normalization.modules.map(module => ({
          ...module,
          originalArtifact: facts.artifact.sha256,
        })),
      },
    };
    const hashInput = {
      ...hashableFacts,
      ...(semanticDelta ? { semanticDelta } : {}),
      ...(runtimeDemand ? { runtimeDemand } : {}),
    };
    const selectedSemanticCandidate = semanticDelta?.candidates.find(candidate => candidate.id === semanticDelta.selection.candidateId) ?? null;
    const unresolved = semanticDelta?.selection.status === 'selected' ? [
      'semantic_delta_generalization_beyond_supported_static_subset',
      'effect_and_authority_proof',
      selectedSemanticCandidate?.verifierPlan.status === 'candidate'
        ? 'independent_verifier_validation_and_authority'
        : 'independent_verifier_synthesis',
      'executable_capability_lowering',
    ] : [
      'intent_to_entry_selection',
      'primitive_and_string_flow_to_network_sink',
      'response_field_semantics',
      'normalized_field_to_original_byte_projection',
      'effect_and_authority_proof',
      'independent_verifier_synthesis',
    ];
    return {
      schema: semanticDelta ? 'uwc-analysis-facts.v2' : 'uwc-analysis-facts.v1',
      product: 'Application Protocol Compiler',
      cli: 'apc',
      maturity: ANALYSIS_MATURITY,
      status: 'partial',
      factSha256: sha256(JSON.stringify(hashInput)),
      durationMs: Number((performance.now() - started).toFixed(3)),
      dispatched: false,
      targetCodeExecuted: false,
      components: {
        wakaru: { version: components.wakaru.version, license: components.wakaru.license, ...wakaruRun },
        jelly: {
          version: components.jelly.version,
          license: components.jelly.license,
          tokensSha256: sha256(tokensBytes),
          ...jellyRun,
        },
      },
      facts,
      ...(semanticDelta ? { semanticDelta } : {}),
      ...(runtimeDemand ? { runtimeDemand } : {}),
      componentDiagnostics: { jelly: diagnostics },
      unresolved,
      claimBoundary: semanticDelta
        ? 'Graph skeleton plus a bounded static semantic/verifier candidate. This report is not an executable capability, effect-authority certificate, or independently validated verifier.'
        : 'Graph skeleton only. This report is not an executable capability or protocol proof.',
    };
  } finally {
    if (validateTemporaryRoot(temporaryRoot)) {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }
}

export { ComponentAnalysisError, MAX_BUNDLE_BYTES };
