// KEEVERBS28: the macOS pasteboard for `apc credentials create-from-clipboard` and `update-from-clipboard`,
// the retired KeeVault broker's "copy it on the site, store it without seeing it" path. The value travels from
// the pasteboard through osascript's stdout pipe into this process and on into the vault; it is never printed.
// A test passes a private pasteboard name; the person's general pasteboard is used only when none is named.
import { execFile } from 'node:child_process';

const OSASCRIPT = '/usr/bin/osascript';
// One item holding plain text. Rich text beside it is fine (a selection copied from a page carries HTML too);
// a file, a URL object, an image or a PDF is not a value to store.
const TEXT_TYPES = new Set(['public.utf8-plain-text', 'public.utf16-external-plain-text', 'public.utf16-plain-text',
  'NSStringPboardType', 'com.apple.traditional-mac-plain-text', 'public.plain-text']);
// Blocked kinds are matched by the part after "public." (whole type names here would read as web domains).
const BLOCKED_PUBLIC_KINDS = new Set(['file-url', 'url', 'png', 'jpeg', 'tiff', 'heic', 'image', 'movie', 'audio']);
const BLOCKED_OTHER = /^(?:com\.adobe\.pdf|com\.compuserve\.gif|NSFilenamesPboardType)$/u;
const blockedType = type => (type.startsWith('public.') && BLOCKED_PUBLIC_KINDS.has(type.slice('public.'.length))) || BLOCKED_OTHER.test(type);

const SCRIPT = String.raw`
ObjC.import('AppKit');
function board(name) { return name ? $.NSPasteboard.pasteboardWithName(name) : $.NSPasteboard.generalPasteboard; }
function run(argv) {
  const [name, op, arg] = argv;
  const pb = board(name);
  if (op === 'clear-if') {
    if (Number(pb.changeCount) !== Number(arg)) return JSON.stringify({ cleared: false, changeCount: Number(pb.changeCount) });
    pb.clearContents;
    return JSON.stringify({ cleared: true, changeCount: Number(pb.changeCount) });
  }
  if (op === 'test-write') {
    pb.clearContents;
    pb.setStringForType($(arg), $.NSPasteboardTypeString);
    return JSON.stringify({ changeCount: Number(pb.changeCount) });
  }
  if (op === 'test-release') { pb.releaseGlobally; return '{}'; }
  const items = pb.pasteboardItems;
  // Counts cross the bridge as strings; Number() makes them numbers.
  const count = items.isNil() ? 0 : Number(items.count);
  const types = count === 1 ? (ObjC.deepUnwrap(items.objectAtIndex(0).types) || []) : [];
  const state = { changeCount: Number(pb.changeCount), items: count, types };
  if (op === 'text') { const text = pb.stringForType($.NSPasteboardTypeString); state.text = text.isNil() ? null : text.js; }
  return JSON.stringify(state);
}`;

function runScript(args, { exec = execFile } = {}) {
  return new Promise((resolve, reject) => {
    exec(OSASCRIPT, ['-l', 'JavaScript', '-e', SCRIPT, ...args], { timeout: 5_000, maxBuffer: 256 * 1024 },
      (error, stdout) => {
        if (error) { reject(new Error('the pasteboard could not be read')); return; }
        try { resolve(JSON.parse(`${stdout}`.trim())); } catch { reject(new Error('the pasteboard could not be read')); }
      });
  });
}

// Whether the pasteboard holds exactly one plain-text item (judged from its type names alone).
export function plainTextItem(state) {
  return state.items === 1 && state.types.some(type => TEXT_TYPES.has(type)) && !state.types.some(blockedType);
}

export function createPasteboard({ name = '', exec } = {}) {
  return Object.freeze({
    /** The change count and the one item's type names: nothing of the value. */
    state: () => runScript([name, 'state'], { exec }),
    /** The change count, type names and the text itself. */
    read: () => runScript([name, 'text'], { exec }),
    /** Clear only when nothing was copied since `changeCount`, so a newer copy survives. */
    clearIfUnchanged: changeCount => runScript([name, 'clear-if', String(changeCount)], { exec }),
    // Test hooks, refused on the general pasteboard so a test never touches the person's clipboard.
    testWrite: text => name ? runScript([name, 'test-write', text], { exec }) : Promise.reject(new Error('test pasteboards are named')),
    testRelease: () => name ? runScript([name, 'test-release'], { exec }) : Promise.resolve({}),
  });
}
