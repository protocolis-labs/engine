// Read-only install contract. Keep setup, ZIP parsers and downloaders out of this
// module: the per-user Firefox launch hook imports it before launching a browser.
import manifest, { receiptMatchesPin, criticalBinaryNames, makeDigestReceipt } from './apc-release-manifest.mjs';

export { receiptMatchesPin, criticalBinaryNames } from './apc-release-manifest.mjs';
export const chromeTarget = (platform, arch) => `${platform}-${platform === 'win32' && arch === 'arm64' ? 'x64' : arch}`;
export function camoufoxVersion(d) {
  try {
    const value = JSON.parse(d.fs.readFileSync(d.join(d.paths.camoufoxDir, 'version.json'), 'utf8'));
    return `${value.version}-${value.release}`;
  } catch { return null; }
}
export function addonDirectory(d) {
  return d.platform === 'darwin'
    ? d.join(d.paths.camoufoxDir, 'Camoufox.app', 'Contents', 'Resources', 'addons', 'UBO')
    : d.join(d.paths.camoufoxDir, 'addons', 'UBO');
}
export function addonVersion(d) {
  try { return JSON.parse(d.fs.readFileSync(d.join(addonDirectory(d), 'manifest.json'), 'utf8')).version; }
  catch { return null; }
}
export function assertInstalledCamoufox(version, pin = manifest.camoufox.version) {
  if (version !== pin) throw Error('Camoufox version differs from the release pin; run apc setup.');
}

export function criticalBinarySizes(d) {
  return Object.fromEntries(criticalBinaryNames(d.platform).map(name => {
    const stat = d.fs.statSync(d.join(d.paths.camoufoxDir, ...name.split('/')));
    if (!stat.isFile() || !Number.isSafeInteger(stat.size) || stat.size <= 0) {
      throw Error(`Camoufox main binary is missing or empty: ${name}; run apc setup.`);
    }
    return [name, stat.size];
  }));
}

// GeoIP is the one asset whose receipt may differ from the pin (H6): apc setup
// takes the pinned tag first, then (pinned 404/410 only) the publisher's current
// release of the same asset, accepted on GitHub's published sha256, else none.
// The receipt records which: `absent`, or exactly { tag, sha256, bytes } of a
// tag other than the pinned one. The pinned tag must still match the pin.
// The sha256 is verified at setup only; a launch checks its form and the size.
export const GEOIP_TAG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export function recordedGeoip(geoip, pin) {
  if (geoip === 'absent') return true;
  return geoip !== null && typeof geoip === 'object' && !Array.isArray(geoip)
    && Object.keys(geoip).length === 3 && typeof geoip.tag === 'string' && GEOIP_TAG.test(geoip.tag)
    && geoip.tag !== pin.geoip?.tag && typeof geoip.sha256 === 'string' && /^[a-f0-9]{64}$/.test(geoip.sha256)
    && Number.isSafeInteger(geoip.bytes) && geoip.bytes > 0 && geoip.bytes <= 8 * 1024 ** 3;
}
/** receiptMatchesPin with GeoIP as the receipt records it; every other asset exactly as pinned. */
export function receiptMatchesInstall(receipt, pin, target) {
  if (!recordedGeoip(receipt?.geoip, pin)) return receiptMatchesPin(receipt, pin, target);
  try { return receiptMatchesPin({ ...receipt, geoip: makeDigestReceipt(pin, target).geoip }, pin, target); }
  catch { return false; }
}

export function installedReceiptMatches(d) {
  try {
    const receipt = JSON.parse(d.fs.readFileSync(d.join(d.paths.camoufoxDir, 'digest-receipt.json'), 'utf8'));
    if (!receiptMatchesInstall(receipt, d.manifest, chromeTarget(d.platform, d.arch))) return false;
    const binaries = criticalBinarySizes(d);
    if (!receipt.binaries || Object.keys(receipt.binaries).length !== Object.keys(binaries).length
      || !Object.entries(binaries).every(([name, size]) => receipt.binaries[name] === size)) return false;
    // GeoIP against what the receipt records (the pin, a verified newer release, or absent).
    return camoufoxVersion(d) === d.manifest.camoufox.version
      && (!d.manifest.ubo.enabled || addonVersion(d) === d.manifest.ubo.version)
      && (receipt.geoip === 'absent'
        || d.fs.statSync(d.join(d.paths.camoufoxDir, 'GeoLite2-City.mmdb')).size === receipt.geoip.bytes);
  } catch { return false; }
}

/** The receipt's GeoIP: 'absent', its { tag, sha256, bytes }, or null (no receipt, or none recorded). */
export function installedGeoip(d) {
  try {
    const { geoip } = JSON.parse(d.fs.readFileSync(d.join(d.paths.camoufoxDir, 'digest-receipt.json'), 'utf8'));
    if (geoip === 'absent') return 'absent';
    return geoip !== null && typeof geoip === 'object' && !Array.isArray(geoip) ? geoip : null;
  } catch { return null; }
}

/** The legacy branch must not evaluate dependencies, including any fs getters. */
export function installedLaunchGuard(layoutKind, d) {
  if (layoutKind === 'legacy') return { applicable: false, reason: 'not applicable' };
  if (layoutKind !== 'per-user') throw Error('Unknown APC install layout; run apc setup.');
  if (!installedReceiptMatches(d)) {
    const error = Error('Camoufox installation is missing or differs from the release receipt; run apc setup.');
    error.code = 'apc_install_required';
    throw error;
  }
  return { applicable: true, pass: true };
}
