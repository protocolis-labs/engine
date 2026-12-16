// KNOWLEDGE32: the one guarded way into the knowledge root, and what keeps it from changing under a writer. Small on
// purpose: the exit-path client loads it. No settings, paths or store modules here, only the file system.
//
// Custody: on the resolved physical path, the root is this user's, 0700 and no link; every ancestor belongs to this user
// or root and no one else can write it (a sticky root-owned folder such as /private/tmp cannot be renamed under us); no
// git checkout or package holds it. Below the root every directory is opened through `openKnowledgeDirectory`, which is
// also what a writer calls again before writing. Nobody else can swap a directory inside a 0700 chain.
//
// One rule keeps the root still: a process reads it once at start, from the setting or the env, and the setting cannot
// change while an owner lease is live. Nothing in the engine coordinates a root change at run time; moving the data is a
// documented manual procedure with `apc knowledge verify`.
import { lstatSync, mkdirSync, readdirSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { FAILURE_LOG_DIRECTORY, failureFencedFolders } from './pure/failure-log-policy.mjs';

const repositoryRoot = path.resolve(import.meta.dirname, '..');
const uid = () => (typeof process.getuid === 'function' ? process.getuid() : null);
const WINDOWS = process.platform === 'win32';
// A name below the nearest existing ancestor has nothing on disk to compare: too wide a fold refuses more, never less.
const comparedName = name => { const text = name.normalize('NFC'); return WINDOWS || process.platform === 'darwin' ? text.toLowerCase() : text; };
const statOf = (file, read = lstatSync) => { try { return read(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
const refusal = reason => Object.assign(new Error(`knowledge root refused: ${reason}`), { code: 'EACCES', knowledgeReason: reason });

/** The path as the disk has it: the deepest part that exists, resolved, then whatever does not exist yet. */
export function physicalPath(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value)) return null;
  let existing = path.resolve(value);
  const tail = [];
  for (;;) {
    let info = null;
    try { info = statOf(existing); } catch (error) {
      if (error.code !== 'ENOTDIR') return null;
      // Locate the blocking file's physical name; custody will report not_directory there, never admit this path.
    }
    if (info !== null) break;
    const parent = path.dirname(existing);
    if (parent === existing) return null;
    tail.unshift(path.basename(existing));
    existing = parent;
  }
  try { return path.join(realpathSync.native(existing), ...tail); } catch { return null; }
}

/**
 * The one answer to "does this lie in or under the root". A physical place is the identity of its nearest existing ancestor
 * plus the literal components below it: two spellings of one folder share it, and a folder that does not exist yet still
 * has one; a place that is a link is the place it names. `value` is walked from its filesystem root one component at a
 * time, each link read and walked in its turn,
 * since realpath of a prefix hides its hops (/x -> /K/hash -> /outside ends outside). Nothing is computed from the whole
 * path. A step that cannot be read, or a loop, counts as inside.
 */
export function physicallyInside(value, requested) {
  if (typeof value !== 'string' || typeof requested !== 'string') return false;
  const steps = text => text.slice(path.parse(text).root.length).split(path.sep).reverse();
  try {
    const tail = [];
    let anchor = requested, identity = statOf(anchor);
    while (identity === null) {
      const parent = path.dirname(anchor);
      if (parent === anchor) return true;
      tail.unshift(path.basename(anchor));
      anchor = parent; identity = statOf(anchor);
    }
    // A link is an existing anchor; follow it or fail closed, never retain its name as a missing tail.
    if (identity.isSymbolicLink()) identity = statSync(anchor);
    if (!identity.isDirectory()) return true;
    const file = path.isAbsolute(value) ? value : path.resolve(value), pending = steps(file);
    const arrived = info => {
      if (info?.dev !== identity.dev || info?.ino !== identity.ino) return false;
      const below = pending.filter(name => name !== '' && name !== '.').reverse();
      return tail.length <= below.length && tail.every((name, index) => comparedName(name) === comparedName(below[index]));
    };
    let place = path.parse(file).root, hops = 0;
    if (arrived(statOf(place))) return true;
    while (pending.length > 0) {
      const name = pending.pop();
      if (name === '' || name === '.') continue;
      const next = name === '..' ? path.dirname(place) : path.join(place, name), info = statOf(next);
      if (arrived(info)) return true;
      if (info?.isSymbolicLink()) {
        if (++hops > 40) return true;
        const target = readlinkSync(next);
        pending.push(...steps(target));
        if (path.isAbsolute(target)) place = path.parse(target).root;
        if (arrived(statOf(place))) return true;
      } else place = next;
    }
    return false;
  } catch { return true; }
}

/** Whether a root lies in a folder the policy fences: the policy names them, this says what reaches one. */
export const knowledgeRootFenced = (root, options) => failureFencedFolders({ platform: process.platform, ...options }).some(folder => physicallyInside(root, folder));

function directoryProblem(info) {
  if (info.isSymbolicLink()) return 'link';
  if (!info.isDirectory()) return 'not_directory';
  if (uid() !== null && info.uid !== uid()) return 'foreign';
  return !WINDOWS && (info.mode & 0o777) !== 0o700 ? 'loose' : null;
}
export const KNOWLEDGE_STORES = Object.freeze(['confirm-memory', 'capability-store', 'procedure-store', 'site-map']); // ENTRYHINTS1112: a site's map is the fourth store
/**
 * What is wrong with this root and where: `{ problem, at }`, or `{ problem: null }`. Reads only; a root that does not exist
 * yet is fine. The store directories already inside it (every label's) are part of its custody, so the owner, the CLI
 * and status all see the same refusal and fall back together, rather than one of them splitting the stores from the log.
 */
export function knowledgeChainProblemAt(physical, { packageRoot = repositoryRoot } = {}) {
  if (physical === null) return { problem: 'path', at: null };
  try {
    const ancestors = [];
    for (let ancestor = physical; ; ancestor = path.dirname(ancestor)) {
      ancestors.push(ancestor);
      if (path.dirname(ancestor) === ancestor) break;
    }
    // Inspect parents first: ENOTDIR below a file is not a missing directory, and the refusal names that file.
    const stats = new Map();
    for (const ancestor of ancestors.slice().reverse()) {
      const info = statOf(ancestor);
      if (ancestor !== physical && info !== null && !info.isDirectory()) return { problem: 'not_directory', at: ancestor };
      stats.set(ancestor, info);
    }
    const root = stats.get(physical);
    if (physicallyInside(physical, packageRoot)) return { problem: 'repository', at: physical };
    if (root !== null) { const problem = directoryProblem(root); if (problem !== null) return { problem, at: physical }; }
    if (root !== null) {
      const scopes = [physical], labels = path.join(physical, 'labels'), labelsInfo = statOf(labels);
      if (labelsInfo !== null) { const problem = directoryProblem(labelsInfo); if (problem !== null) return { problem, at: labels }; for (const item of readdirSync(labels, { withFileTypes: true })) if (!item.isFile()) scopes.push(path.join(labels, item.name)); } // a plain file is no label
      for (const scope of scopes) for (const name of scope === physical ? [FAILURE_LOG_DIRECTORY, ...KNOWLEDGE_STORES] : ['', ...KNOWLEDGE_STORES]) {
        const info = statOf(path.join(scope, name));
        if (info !== null) { const problem = directoryProblem(info); if (problem !== null) return { problem, at: path.join(scope, name) }; }
      }
    }
    for (const ancestor of ancestors) {
      if (statOf(path.join(ancestor, '.git')) !== null) return { problem: 'repository', at: ancestor };
      if (ancestor !== physical) {
        const info = stats.get(ancestor);
        if (info !== null && !WINDOWS) {
          if (uid() !== null && info.uid !== uid() && info.uid !== 0) return { problem: 'ancestor', at: ancestor };
          if ((info.mode & 0o022) !== 0 && !((info.mode & 0o1000) !== 0 && info.uid === 0)) return { problem: 'ancestor', at: ancestor };
        }
      }
      if (path.dirname(ancestor) === ancestor) return { problem: null, at: null };
    }
  } catch { return { problem: 'unreadable', at: physical }; }
}
/** The closed word alone. */
export const knowledgeChainProblem = (physical, options) => knowledgeChainProblemAt(physical, options).problem;

/**
 * What the pure decision needs from the disk, or null when nothing was asked for (then nothing here touches the disk).
 * `dir` is a run's own folder: named by the adapters that may name it.
 */
export function knowledgeFacts({ env = {}, knowledgeRoot = null, packageRoot = repositoryRoot, dir, home = env.HOME || env.USERPROFILE || homedir(), cwd } = {}) {
  const wanted = typeof env.APC_KNOWLEDGE_ROOT === 'string' && env.APC_KNOWLEDGE_ROOT.trim() !== '' ? env.APC_KNOWLEDGE_ROOT : knowledgeRoot;
  if (typeof wanted !== 'string' || wanted.trim() === '') return null;
  let root = physicalPath(wanted), custody = knowledgeChainProblem(root, { packageRoot });
  // The name asked for must not itself be a link: resolving it away would hide what the root really is.
  try { if (custody === null && path.isAbsolute(wanted) && statOf(path.resolve(wanted))?.isSymbolicLink()) custody = 'link'; } catch { custody = 'unreadable'; }
  if (custody === null && knowledgeRootFenced(root, { env, home })) custody = 'path';
  // Relative names remain invalid policy inputs. Only physical containment
  // walks resolve them against an embedded client's cwd.
  const atCwd = value => cwd === undefined || typeof value !== 'string' ? value : path.resolve(cwd, value);
  return { root, custody, ...(dir === undefined ? {} : { dir: physicalPath(dir) ?? dir, dirInside: physicallyInside(atCwd(dir), atCwd(root ?? wanted)) }) };
}

/** The one way to a directory under the root: the whole chain checked, anything missing made 0700. Throws when refused. */
export function openKnowledgeDirectory(root, ...parts) {
  const problem = knowledgeChainProblem(root);
  if (problem !== null) throw refusal(problem);
  return openCheckedKnowledgeDirectory(root, ...parts);
}
/** The directory walk after this caller has checked the chain, at startup or immediately before a write. */
export function openCheckedKnowledgeDirectory(root, ...parts) {
  const names = parts.flatMap(item => item.split(/[\\/]/u)).filter(Boolean);
  if (names.includes('..')) throw refusal('outside'); // no name walks out of the root, and nothing is made for one that tries
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const check = directory => { const problem = directoryProblem(lstatSync(directory)); if (problem !== null) throw refusal(problem); };
  check(root);
  let current = root;
  for (const part of names) {
    current = path.join(current, part);
    try { mkdirSync(current, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
    check(current);
  }
  return current;
}
