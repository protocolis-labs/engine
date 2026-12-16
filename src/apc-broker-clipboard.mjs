// BROKERLEARN28 (learned from the KeeVault agent-broker's native clipboard): a secret the broker copies stays on this
// Mac — current-host-only, so Universal Clipboard never carries it to another device — and is marked concealed and
// transient (the nspasteboard.org types) so a clipboard manager that honours them neither shows nor keeps it. The
// timed clear is unchanged (the TUI's own: it empties the clipboard while it still holds that value).
// The value travels to the copier on standard input only (never argv or the environment). `pasteboard` names a
// private pasteboard in place of the general one (the tests use one, so they never touch the person's clipboard).
import { spawnSync } from 'node:child_process';

const OSASCRIPT = '/usr/bin/osascript';
export const CONCEALED_TYPES = Object.freeze(['org.nspasteboard.ConcealedType', 'org.nspasteboard.TransientType']);
// NSPasteboardContentsCurrentHostOnly is 1 << 0. prepareForNewContents answers the new change count; writing the
// string and the marker types under that ownership does not move it again.
export const COPY_SCRIPT = `function run(argv) {
  ObjC.import('AppKit');
  const pb = argv.length && argv[0] ? $.NSPasteboard.pasteboardWithName(argv[0]) : $.NSPasteboard.generalPasteboard;
  const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  const text = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding);
  if (!text || text.isNil()) return 'fail';
  const generation = pb.prepareForNewContentsWithOptions(1);
  if (!pb.setStringForType(text, $.NSPasteboardTypeString)) return 'fail';
  for (const type of ${JSON.stringify(CONCEALED_TYPES)}) pb.setStringForType($(''), type);
  return String(generation);
}`;
const generationOf = value => (/^\d+$/u.test(`${value ?? ''}`.trim()) ? `${value}`.trim() : null);

// {generation} once the value is on the clipboard, current-host-only and marked concealed; null when it could not be
// put there (the caller falls back to its plain copy).
export function copyToClipboard(value, { pasteboard = null, run = spawnSync, platform = process.platform } = {}) {
  if (platform !== 'darwin' || typeof value !== 'string') return null;
  try {
    const result = run(OSASCRIPT, ['-l', 'JavaScript', '-e', COPY_SCRIPT, ...(pasteboard ? [pasteboard] : [])],
      { input: value, encoding: 'utf8', timeout: 5_000, stdio: ['pipe', 'pipe', 'ignore'] });
    const generation = result?.status === 0 ? generationOf(result.stdout) : null;
    return generation === null ? null : { generation };
  } catch { return null; }
}
