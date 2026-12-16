import { validateBrowserKernelGuardianImageRelease } from './browser-kernel-guardian-image-release.mjs';

// This is a release specification compiled from the run-08 package receipt
// (ae13cd4e7a253e7bddfeb994cd828f4ddfe0f324ba8708bf3312b96334097b61),
// independently checked by package audit-08. Host installation is separate.
// It is not installation, VM, process, or containment evidence.
export const BROWSER_KERNEL_GUARDIAN_INSTALLED_IMAGE_RELEASE =
  validateBrowserKernelGuardianImageRelease({
    schema: 'apc-browser-kernel-guardian-image-release.v2',
    startupProtocol: 'apc-guardian-control-ready.v1',
    platform: 'linux-arm64',
    rootfs: {
      bytes: 1_610_612_736,
      sha256: '12670dd4e0a56baedfff2a52f65456656158ce40b57cd6c3c898587cde6cde98',
    },
    release: {
      schema: 'apc-browser-kernel-guardian-release.v1',
      nodeSha256: 'd8fa08f79c8198c5a5ccc9faa5a69803052703fc9513f99e7200e0ab42e1d799',
      workerEntrypointSha256: '5692890e3667e94bb9676458c6d1f1604a9297dc273f9d22568494a10298f9aa',
      chromiumSha256: 'd19375a2d9c29a8fe5e53ecd18409ab011dfd2b294a635dc7d113fa81dc96285',
      shimSha256: '637a850dfce35112fa27db050095f7296a820bd0e5b1dbec7de551b4f97b949d',
      guardianSha256: '637a850dfce35112fa27db050095f7296a820bd0e5b1dbec7de551b4f97b949d',
      controllerSha256: '72bae09048864a6b3bd47f4d5fdf9976d1cdbcd387bccf8ab7e40f08443fab5f',
      contractSha256: 'e7aae9b7b7e1acd2aaa8591dc31b525d40d52ea180f11d0c2b0ae24c642a01f3',
    },
    guardianReleaseSha256: '57617e17566308848fce4168f1890f54fb582966ed47e40299eed2fe06279887',
    guestInitSha256: 'c0cba89e01c78440af3c5b8e6a2ac0277b7b3da7aa350e5b50846a3b3a69cb75',
    guestSourceClosureSha256: '134013e967c5df266f9a434d42b4b5f14b04926bb3717b205afb45c2c068a9d2',
    ports: { controlPort: 5_000, guardianPort: 512, proxyPort: 3_128 },
  });

export const BROWSER_KERNEL_GUARDIAN_TRUSTED_ARTIFACT_MANIFEST = Object.freeze({
  schema: 'apc-browser-kernel-firecracker-trusted-artifact-manifest.v2',
  jailer: Object.freeze({ path: '/opt/apc/firecracker/jailer-v1.16.1-aarch64', size: 1_916_808, sha256: '7db39d34991ccdd8d12aacab384b1dcbe35e79c27823e4e4d33725d4b504edd7' }),
  firecracker: Object.freeze({ path: '/opt/apc/firecracker/firecracker-v1.16.1-aarch64', size: 3_254_360, sha256: '71ca0733576579a75cef268a8fd0ae0629b761b9844559c611f144132ac6038a' }),
  kernel: Object.freeze({ path: '/opt/apc/guardian/kernel/Image-789cf66250a86a32', size: 18_313_728, sha256: '789cf66250a86a32e25792ac1e53243b91ec302c65e9673f1072593724051b5b' }),
  rootfs: Object.freeze({ path: '/opt/apc/guardian/12670dd4e0a56bae/rootfs.ext4', size: 1_610_612_736, sha256: '12670dd4e0a56baedfff2a52f65456656158ce40b57cd6c3c898587cde6cde98' }),
  helper: null,
  guardianRelease: Object.freeze({ path: '/opt/apc/guardian/12670dd4e0a56bae/guardian-image-release.json', size: 1_225, sha256: '50ca9d3902b6af118f360b34196eafdf97ac50c58af6ab8285242f3a2a6d17d4' }),
});
