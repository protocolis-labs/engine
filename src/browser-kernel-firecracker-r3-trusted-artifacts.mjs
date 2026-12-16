import {
  BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST,
  createBrowserKernelFirecrackerTrustedArtifactSource,
  createInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
} from './browser-kernel-firecracker-trusted-artifacts.mjs';

const SOURCES = new WeakSet();

export { BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST };

const R3_EXPECTATION = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-r3-trusted-artifact-source.v1',
  manifest: BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST,
  artifactCount: 5,
  candidateOnly: true,
  browserAuthority: false,
});

export class BrowserKernelFirecrackerR3TrustedArtifactsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelFirecrackerR3TrustedArtifactsError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelFirecrackerR3TrustedArtifactsError(code, message);
}

/**
 * Source-owned composition for exactly the offline-promoted EXP207 R3
 * artifact set. The generic verifier keeps its no-follow descriptor, path,
 * root-owner, mode, link-count, race, and streamed-digest protections; this
 * wrapper supplies no caller-controlled manifest or I/O configuration.
 */
export function createBrowserKernelFirecrackerR3TrustedArtifactSource(...args) {
  if (args.length !== 0) {
    fail(
      'browser_kernel_firecracker_r3_trusted_artifacts_configuration_forbidden',
      'the R3 trusted artifact source accepts no caller configuration',
    );
  }
  const verifier = createBrowserKernelFirecrackerTrustedArtifactSource(
    BROWSER_KERNEL_FIRECRACKER_R3_TRUSTED_ARTIFACT_MANIFEST,
  );
  const source = Object.freeze({
    schema: 'apc-browser-kernel-firecracker-r3-trusted-artifact-source.v1',
    expectation: R3_EXPECTATION,
    async open(...openArgs) {
      if (openArgs.length !== 0) {
        fail(
          'browser_kernel_firecracker_r3_trusted_artifacts_configuration_forbidden',
          'the R3 trusted artifact source accepts no open configuration',
        );
      }
      return verifier.open();
    },
    candidateOnly: true,
    browserAuthority: false,
  });
  SOURCES.add(source);
  return source;
}

export function isBrowserKernelFirecrackerR3TrustedArtifactSource(value) {
  return Boolean(value && typeof value === 'object' && SOURCES.has(value));
}

export {
  createInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
  isInstalledBrowserKernelFirecrackerR3TrustedArtifactSource,
};

export function browserKernelFirecrackerR3TrustedArtifactsVersion() {
  return 'r3-browser-kernel-firecracker-trusted-artifacts-v1';
}
