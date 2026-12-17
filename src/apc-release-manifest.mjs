// Release data only: safe for launch guards to import without setup or ZIP code.
// The director captures Chrome digests; null means REQUIRED AND NOT CAPTURED.
// Chrome for Testing 148.0.7778.96: captured on 3 Oct 2026 through setup's own downloader
// (tools/release/capture-chrome-digests.mjs --capture --first-capture); every archive passed the entry rules.
// Setup must refuse a selected download until both required fields are populated.
function deepFreeze(value) {
  for (const child of Object.values(value)) {
    if (child && typeof child === 'object') deepFreeze(child);
  }
  return Object.freeze(value);
}

const manifest = deepFreeze({
  "schema": "apc-release-manifest.v1",
  "measured": {
    "chrome": "unknown (dev tree)",
    "geoip": {
      "bytes": 65886987,
      "sha256": "9a44fc3a21f013a20d3098038af6b8d6de45d8ae22385c94cd7723ee1a0e00e5"
    }
  },
  "chrome": {
    "version": "148.0.7778.96",
    "assets": {
      "darwin-arm64": {
        "url": "https://storage.googleapis.com/chrome-for-testing-public/148.0.7778.96/mac-arm64/chrome-mac-arm64.zip",
        "sha256": "fbab7ac5c63f72771a7cd79ab15ed6f198b0f9567ec927c9cf5ece3b1f08ffb1",
        "bytes": 177411466
      },
      "darwin-x64": {
        "url": "https://storage.googleapis.com/chrome-for-testing-public/148.0.7778.96/mac-x64/chrome-mac-x64.zip",
        "sha256": "9d896b8c242652fe274b5ff7029853ac4b1471086ecfe48a675552783323108a",
        "bytes": 187779698
      },
      "linux-x64": {
        "url": "https://storage.googleapis.com/chrome-for-testing-public/148.0.7778.96/linux64/chrome-linux64.zip",
        "sha256": "e58a0612f6156ad287ff392c681f6e1154d0c938feccf631d0c5d7abf3bbf81a",
        "bytes": 183945705
      },
      "win32-x64": {
        "url": "https://storage.googleapis.com/chrome-for-testing-public/148.0.7778.96/win64/chrome-win64.zip",
        "sha256": "6cd8c5f6eeff7b6515dbcd35d050f696da3f7eac4b4a209c06e3d4354c2704a6",
        "bytes": 190733461
      },
      "win32-ia32": {
        "url": "https://storage.googleapis.com/chrome-for-testing-public/148.0.7778.96/win32/chrome-win32.zip",
        "sha256": "635096b2da80093a32888b8c0a13e8009625a9e2383d667bf094779c58d3064b",
        "bytes": 164287089
      }
    }
  },
  "camoufox": {
    "version": "152.0.4-beta.30",
    "tag": "v152.0.4-beta.30",
    "assets": {
      "linux-arm64": {
        "url": "https://github.com/daijro/camoucat/releases/download/v152.0.4-beta.30/camoufox-152.0.4-beta.30-lin.arm64.zip",
        "sha256": "60447260af8bebdb0ec3f2aa72f687b879e5598367303de2e3fdbc7a5be8c124",
        "bytes": 653870625
      },
      "linux-x64": {
        "url": "https://github.com/daijro/camoucat/releases/download/v152.0.4-beta.30/camoufox-152.0.4-beta.30-lin.x86_64.zip",
        "sha256": "5720d45b894ce1770543de024c6f10d514b38be560fa2dc3226b3d8586caf672",
        "bytes": 663467670
      },
      "darwin-arm64": {
        "url": "https://github.com/daijro/camoucat/releases/download/v152.0.4-beta.30/camoufox-152.0.4-beta.30-mac.arm64.zip",
        "sha256": "3b43e766574f286a6a63296cf58b660b7a3120952086c869b4df4c9a71604bc3",
        "bytes": 312665777
      },
      "darwin-x64": {
        "url": "https://github.com/daijro/camoucat/releases/download/v152.0.4-beta.30/camoufox-152.0.4-beta.30-mac.x86_64.zip",
        "sha256": "f12f90a3650478e670064a2f071c13b998fdd1125f79dc9f6cad5a9b9395b4bc",
        "bytes": 319886717
      },
      "win32-ia32": {
        "url": "https://github.com/daijro/camoucat/releases/download/v152.0.4-beta.30/camoufox-152.0.4-beta.30-win.i686.zip",
        "sha256": "01bd3383af3707f7f44f39f91f060a40e0d5909146ec6fdb439687bf4d4e4fac",
        "bytes": 478731993
      },
      "win32-x64": {
        "url": "https://github.com/daijro/camoucat/releases/download/v152.0.4-beta.30/camoufox-152.0.4-beta.30-win.x86_64.zip",
        "sha256": "ea52a02fb1cfb1813ef6a326bea03fb2b650c9774143d953a94a27bfc8f10072",
        "bytes": 493141328
      }
    }
  },
  "ubo": {
    "enabled": false
  },
  "geoip": {
    "route": "fetch-on-target",
    "tag": "2026.12.01",
    "asset": {
      "url": "https://github.com/P3TERX/GeoLite.mmdb/releases/download/2026.12.01/GeoLite2-City.mmdb",
      "sha256": "273fb3dc005316d03d7a2c6c9759bce437d4648975023aaedf21f11eb25b8755",
      "bytes": 50342380
    }
  }
});

export default manifest;

function invalid(detail) {
  const error = new Error(`apc_release_manifest_invalid: ${detail}`);
  error.code = 'apc_release_manifest_invalid';
  throw error;
}

function assetPin(asset, label) {
  if (!asset || typeof asset.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(asset.sha256) ||
      !Number.isSafeInteger(asset.bytes) || asset.bytes <= 0 || asset.bytes > 8 * 1024 ** 3) {
    invalid(`${label} requires a SHA256 digest and positive safe-integer byte size of at most 8 GiB`);
  }
  let url;
  try { url = new URL(asset.url); } catch { invalid(`${label} requires an HTTPS URL`); }
  if (url.protocol !== 'https:' || url.username || url.password) invalid(`${label} requires an HTTPS URL`);
  return { sha256: asset.sha256.toLowerCase(), bytes: asset.bytes };
}

/** Shared origin and version-label policy, including uncaptured Chrome assets. */
export function assertAssetOrigin(asset, role, pin = manifest) {
  let url;
  try { url = new URL(asset?.url); } catch { invalid(`${role} asset origin refused`); }
  const clean = url.protocol === 'https:' && !url.username && !url.password && !url.port && !url.search && !url.hash;
  const pathname = url.pathname;
  const allowed = role === 'chrome'
    ? url.hostname === 'storage.googleapis.com' && pathname.startsWith(`/chrome-for-testing-public/${pin.chrome?.version}/`)
    : role === 'camoufox'
      ? url.hostname === 'github.com' && pathname.startsWith(`/daijro/camoucat/releases/download/${pin.camoufox?.tag}/camoufox-${pin.camoufox?.version}-`)
      : role === 'geoip'
        ? url.hostname === 'github.com' && pathname === `/P3TERX/GeoLite.mmdb/releases/download/${pin.geoip?.tag}/GeoLite2-City.mmdb`
        : role === 'ubo'
          ? url.hostname === 'addons.mozilla.org' && /^\/firefox\/downloads\/file\/\d+\/[^/]+$/.test(pathname) && pathname.endsWith(`-${pin.ubo?.version}.xpi`)
          : false;
  if (!clean || !allowed) invalid(`${role} asset origin or version label refused`);
  return url;
}

/** Release gate; setup additionally validates the assets selected for its target. */
export function assertReleaseManifest(pin, { release = false } = {}) {
  if (pin?.schema !== 'apc-release-manifest.v1') invalid('unsupported schema');
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(pin.chrome?.version ?? '')) invalid('Chrome version missing');
  if (typeof pin.camoufox?.version !== 'string' || !pin.camoufox.version) invalid('Camoufox version missing');
  if (typeof pin.camoufox?.tag !== 'string' || !pin.camoufox.tag) invalid('Camoufox tag missing');
  if (typeof pin.ubo?.enabled !== 'boolean') invalid('uBO enabled must be explicit');
  if (typeof pin.geoip?.tag !== 'string' || !pin.geoip.tag) invalid('GeoIP tag missing');
  for (const target of ['darwin-arm64', 'darwin-x64', 'linux-x64', 'win32-x64', 'win32-ia32']) {
    const asset = pin.chrome?.assets?.[target];
    if (!asset || !Object.hasOwn(asset, 'sha256') || !Object.hasOwn(asset, 'bytes')) {
      invalid(`Chrome ${target} requires explicit SHA256 and byte-size fields`);
    }
    assertAssetOrigin(asset, 'chrome', pin);
    if (release || asset.sha256 !== null || asset.bytes !== null) assetPin(asset, `Chrome ${target}`);
  }
  for (const target of ['linux-arm64', 'linux-x64', 'darwin-arm64', 'darwin-x64', 'win32-ia32', 'win32-x64']) {
    assertAssetOrigin(pin.camoufox?.assets?.[target], 'camoufox', pin);
    assetPin(pin.camoufox?.assets?.[target], `Camoufox ${target}`);
  }
  if (pin.ubo.enabled || Object.hasOwn(pin.ubo, 'asset')) {
    if (typeof pin.ubo.version !== 'string' || !pin.ubo.version) invalid('uBO version missing');
    assertAssetOrigin(pin.ubo.asset, 'ubo', pin);
    assetPin(pin.ubo.asset, 'uBO');
  }
  assertAssetOrigin(pin.geoip.asset, 'geoip', pin);
  assetPin(pin.geoip.asset, 'GeoIP');
  const measuredGeoip = pin.measured?.geoip;
  const geoipKnown = measuredGeoip && typeof measuredGeoip === 'object'
    && Number.isSafeInteger(measuredGeoip.bytes) && measuredGeoip.bytes > 0
    && /^[a-f0-9]{64}$/i.test(measuredGeoip.sha256 ?? '');
  if (!geoipKnown && measuredGeoip !== 'unknown (dev tree)') invalid('measured.geoip requires bytes and sha256 or unknown (dev tree)');
  if (release && !geoipKnown) invalid('measured.geoip is unknown; record the measured database before release');
  if (release && !/^\d+\.\d+\.\d+\.\d+$/.test(pin.measured?.chrome ?? '')) {
    invalid('measured.chrome is unknown; fill it from the L-1 benchmark control receipts before release');
  }
  return true;
}

/** Receipt is written after all pinned Camoufox-tree contents and version metadata. */
export function makeDigestReceipt(pin, target, binaries = {}) {
  if (typeof target !== 'string' || !target) invalid('receipt target missing');
  if (typeof pin.camoufox?.version !== 'string' || !pin.camoufox.version) invalid('Camoufox version missing');
  if (typeof pin.geoip?.tag !== 'string' || !pin.geoip.tag) invalid('GeoIP tag missing');
  if (typeof pin.ubo?.enabled !== 'boolean') invalid('uBO enabled must be explicit');
  if (pin.ubo.enabled && (typeof pin.ubo.version !== 'string' || !pin.ubo.version)) invalid('uBO version missing');
  return {
    schema: 'apc-install-receipt.v1',
    target,
    binaries: { ...binaries },
    camoufox: { version: pin.camoufox.version, ...assetPin(pin.camoufox?.assets?.[target], `Camoufox ${target}`) },
    ubo: pin.ubo.enabled
      ? { enabled: true, version: pin.ubo.version, ...assetPin(pin.ubo.asset, 'uBO') }
      : { enabled: false },
    geoip: { tag: pin.geoip.tag, ...assetPin(pin.geoip.asset, 'GeoIP') },
  };
}

// Relative POSIX names make receipts independent of the staging root and OS.
export function criticalBinaryNames(platform) {
  if (platform === 'darwin') return ['Camoufox.app/Contents/MacOS/camoufox', 'Camoufox.app/Contents/MacOS/XUL'];
  if (platform === 'win32') return ['camoufox.exe', 'xul.dll'];
  if (platform === 'linux') return ['camoufox-bin', 'libxul.so'];
  throw Error(`Unsupported Camoufox platform: ${platform}`);
}

/** Pure launch-guard contract. Missing, stale or partial receipts fail closed. */
export function receiptMatchesPin(receipt, pin, target) {
  try {
    const expected = makeDigestReceipt(pin, target);
    const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    const names = criticalBinaryNames(target.split('-')[0]);
    if (!record(receipt?.binaries) || Object.keys(receipt.binaries).length !== names.length
      || !names.every(name => Object.hasOwn(receipt.binaries, name)
        && Number.isSafeInteger(receipt.binaries[name]) && receipt.binaries[name] > 0)) return false;
    expected.binaries = receipt.binaries;
    const matches = (actual, wanted) => record(actual)
      && Object.keys(actual).length === Object.keys(wanted).length
      && Object.entries(wanted).every(([key, value]) => Object.hasOwn(actual, key)
        && (record(value) ? matches(actual[key], value) : actual[key] === value));
    // This receipt records install completeness, not a security boundary: an
    // actor who can replace the installed files can replace the receipt too.
    return matches(receipt, expected);
  } catch { return false; }
}
