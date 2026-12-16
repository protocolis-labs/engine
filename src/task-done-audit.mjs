// Explicit host-configured private sink. No default path; never reads audit
// contents. A sealed record is exclusively created, fsynced and never rewritten.
import { constants, fstatSync, fchmodSync, mkdirSync, lstatSync, realpathSync, openSync, writeFileSync, writeSync, closeSync, fsyncSync,
  fsync, close, readdirSync, statSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { canonicalTaskJSON, taskDigest } from './task-binding.mjs';
import { taskDoneTier } from './task-reply-codec.mjs';
import { taskDoneRecord } from './task-done-records.mjs';
import { taskDoneLedgerText, taskDoneWitnessSha256 } from './task-done-proof.mjs';
import { normWhole } from './task-proof-values.mjs';
// CERT r6: the private record holds no typed value. Every string a record holds (a member's name included)
// passes the owner's typed-value scrub, the one every reply passes, before anything is written; the scrub is
// handed to the sink as it is handed to the terminal that builds the certificate. Schema note, stated in every
// record a sink with a scrub writes (`masking`): the record's digests of page text (the proof's
// `witnessSha256`, `answerSha256`; `projection_digest` in the kit rows) are computed over the MASKED form the
// record holds, so a record verifies against itself. `masked: true` says the scrub changed something: such a
// finish carries no certificate (the terminal withholds it by the same rule as for the certificate member, and
// the sink refuses to write a masked record beside one), and the record states the need. With nothing to mask
// the masked form is the form as read and a record's bytes are those of the same record without a scrub, plus
// the two statements.
// Derived forms. The proof keeps page text in its own normal form beside the text as read (NFKC, case folded,
// white space collapsed: normWhole), and the owner's scrub, which compares the value as typed, does not know a
// folded copy. So once the scrub has masked a span somewhere in a record, every other string of that record
// whose fold holds the fold of that span is masked WHOLE, by the scrub's own thresholds taken on the folds:
// equal to it at any length, containing it at 6 characters or more, or holding 12 or more of its leading
// characters. This only ever adds masking to a record the scrub already changed.
export const TASK_DONE_TYPED_VALUE_NEED = 'a certificate free of typed values';
export const TASK_DONE_AUDIT_MASKING = 'every string of this record passed the owner\'s typed-value scrub before it was written; witnessSha256, answerSha256 and projection_digest are computed over this masked form';
const UNPLAIN = Symbol('unplain');
// A number can hold 12 characters of a typed value only when it is written with 12 or more: shorter ones (a
// count, a coordinate) are not text the page echoed and are left to be numbers.
const longNumber = value => typeof value === 'number' && Number.isFinite(value) && String(value).length >= 12;
const fold = text => (normWhole(text) ?? '').replace(/\p{White_Space}+/gu, '');
// The longest run of `span`'s leading characters that `text` holds.
function leadingRun(text, span) {
  let best = 0;
  for (let at = text.indexOf(span[0]); at >= 0 && best < span.length; at = text.indexOf(span[0], at + 1)) {
    let run = 1;
    while (run < span.length && text[at + run] === span[run]) run += 1;
    if (run > best) best = run;
  }
  return best;
}
// What the scrub replaced in each changed string (between the text both forms share at their ends), folded, with
// the mask as the scrub wrote it there; then every unchanged string that holds such a fold.
function derivedChanges(list, changes) {
  const spans = new Map();
  for (const [from, to] of changes) {
    if (typeof from !== 'string') continue;
    const limit = Math.min(from.length, to.length);
    let head = 0, tail = 0;
    while (head < limit && from[head] === to[head]) head += 1;
    while (tail < limit - head && from[from.length - 1 - tail] === to[to.length - 1 - tail]) tail += 1;
    const span = fold(from.slice(head, from.length - tail));
    if (span && !spans.has(span)) spans.set(span, to.slice(head, to.length - tail));
  }
  const derived = new Map();
  if (!spans.size) return derived;
  for (const text of list) {
    if (typeof text !== 'string' || changes.has(text)) continue;
    const key = fold(text);
    if (!key) continue;
    for (const [span, mask] of spans) {
      if (key === span || (span.length >= 6 && key.includes(span)) || (span.length >= 12 && leadingRun(key, span) >= 12)) { derived.set(text, mask); break; }
    }
  }
  return derived;
}
/** `value` as the sink may write it: `{ masked: false, value }` (the same object) when the scrub changes no string
 * of it, else `{ masked: true, value: <a plain copy with every changed string replaced> }`. One scrub call over
 * the distinct strings, whatever is shared inside the value. Throws when the scrub does. */
export function maskTaskDoneRecord(scrub, value) {
  const collect = root => {
    const seen = new Set(), texts = new Set(), numbers = new Set();
    const visit = item => {
      if (typeof item === 'string') { texts.add(item); return; }
      if (item === null || typeof item !== 'object') {
        if (longNumber(item)) numbers.add(item);
        else if (['function', 'symbol', 'bigint'].includes(typeof item)) throw UNPLAIN;
        return;
      }
      if (seen.has(item)) return;
      seen.add(item);
      if (Array.isArray(item)) { for (let index = 0; index < item.length; index += 1) visit(item[index]); return; }
      const prototype = Object.getPrototypeOf(item);
      if ((prototype !== Object.prototype && prototype !== null) || typeof item.toJSON === 'function') throw UNPLAIN;
      for (const key of Object.keys(item)) { texts.add(key); visit(item[key]); }
    };
    visit(root);
    return [...texts, ...numbers];
  };
  let root = value, list;
  // Anything that is not plain data is taken in the form JSON gives it, which is the form that is written.
  try { list = collect(root); } catch (error) { if (error !== UNPLAIN) throw error; root = JSON.parse(JSON.stringify(value)); list = collect(root); }
  const scrubbed = scrub(list);
  if (!Array.isArray(scrubbed) || scrubbed.length !== list.length) throw new Error('typed-value scrub unavailable');
  const changes = new Map();
  for (let index = 0; index < list.length; index += 1) {
    if (scrubbed[index] === list[index]) continue;
    if (typeof scrubbed[index] !== 'string') throw new Error('typed-value scrub unavailable');
    changes.set(list[index], scrubbed[index]);
  }
  if (changes.size === 0) return { masked: false, value };
  for (const [text, mask] of derivedChanges(list, changes)) changes.set(text, mask);
  const copies = new Map();
  const copy = item => {
    if (typeof item === 'string' || typeof item === 'number') return changes.has(item) ? changes.get(item) : item;
    if (item === null || typeof item !== 'object') return item;
    const done = copies.get(item);
    if (done !== undefined) return done;
    if (Array.isArray(item)) {
      const out = new Array(item.length); copies.set(item, out);
      for (let index = 0; index < item.length; index += 1) out[index] = copy(item[index]);
      return out;
    }
    const out = {}; copies.set(item, out);
    for (const key of Object.keys(item)) Object.defineProperty(out, changes.has(key) ? changes.get(key) : key,
      { value: copy(item[key]), enumerable: true, writable: true, configurable: true });
    return out;
  };
  return { masked: true, value: copy(root) };
}
// What a finish's record holds besides its schema line and summary, in the order it is written.
const recordMembers = (entry, certificate) => ({
  binding: entry.token?.binding ?? null,
  bindingHash: entry.token?.hash ?? null,
  generation: entry.token?.generation ?? null,
  contract: entry.contract, admission: entry.admission,
  sourceRecord: entry.sourceRecord,
  finish: entry.command, facts: entry.facts,
  verdict: entry.verdict, ...(certificate !== undefined ? { certificate } : {}),
  ...(entry.answerSha256 ? { answerSha256: entry.answerSha256, answerRows: entry.answerRows } : {}),
});
/** Whether the scrub would change the record of this finish (the terminal asks before it lets a certificate leave). */
export const taskDoneRecordTyped = (scrub, entry) => maskTaskDoneRecord(scrub, recordMembers(entry)).masked;
// A masked record's digests, taken again over what it now holds (the same functions the unmasked ones come from).
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
function maskedDigests(members) {
  const out = { ...members }, proof = plain(out.verdict) ? out.verdict.coreProof : null;
  if (plain(proof) && typeof proof.witnessSha256 === 'string') out.verdict = { ...out.verdict, coreProof: { ...proof, witnessSha256: taskDoneWitnessSha256(proof) } };
  if (typeof out.answerSha256 === 'string' && Array.isArray(out.answerRows)) out.answerSha256 = taskDigest(out.answerRows.flat());
  return out;
}

// N4 consumes the wire JSON in Python: decimal fractional values below 1e-4
// are printed in scientific notation there, with a two-digit exponent. Integer
// tokens remain integers, even above binary64's safe range; do not retype them.
export function taskAuditDigest(value) {
  const numberJSON=n=>{
    const raw=JSON.stringify(n);
    if(!raw.includes('.') && !raw.includes('e'))return raw;
    const text=n!==0 && Math.abs(n)<1e-4?n.toExponential():raw;
    return text.replace(/e([+-]?)(\d)$/u,(_,sign,digit)=>`e${sign||'+'}0${digit}`);
  };
  return createHash('sha256').update(canonicalTaskJSON(value,numberJSON)).digest('hex');
}
// The display name is never an equality test: compare all 256 bits with the
// finish's own admitted values before deriving the short certificate name.
export function taskAnswerName(answerSha256, admittedValues) {
  if (!Array.isArray(admittedValues) || !admittedValues.length
    || !admittedValues.every(value => typeof value === 'string')
    || !/^[0-9a-f]{64}$/u.test(answerSha256 ?? '')
    || answerSha256 !== taskDigest(admittedValues)) throw new Error('answer digest mismatch');
  return `answer ${answerSha256.slice(0, 16)}`;
}
const id=v=>typeof v==='string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$/u.test(v);
const oldKind=k=>['ORIGIN','ENTITY','FIRST','PICK','ALL','ATLEAST','ANY','WINDOW','SORT','CLOSED','ANSWER'].includes(k)?k
  : ['DATEFIELD','COUNTFIELD','LOCATION','FILTER','RANGE'].includes(k)?'FIELDS'
  : k==='PRESENTATION'?'DISPLAY':k==='UNCONSUMED'?'CONTRACT':k.startsWith('FRESH')||k==='FRESH'?'FRESHNESS':'AGENT-CHECK';
export function taskKitRows({version='v2',metadata,summary,projection=null,answerRows=[],requirements=[],needs=[],scrub=null}) {
  if(!['v1','v2'].includes(version))throw Error('task_audit_version');
  try {summary=taskDoneRecord(summary);} catch {throw Error('task_audit_status');}
  // CERT r6: with a scrub the rows hold the masked form, and projection_digest is that form's digest.
  let masked=false;
  if(scrub){
    const result=maskTaskDoneRecord(scrub,{projection,answerRows,requirements,needs});
    masked=result.masked;({projection,answerRows,requirements,needs}=result.value);
    if(masked && taskDoneTier(summary.status))throw Error('task_audit_typed_value');
  }
  const {task_id,task_binding_sha256,family,finish_id,run_id,operation_id,source,model,perturbation_kind=null}=metadata;
  if(![task_id,finish_id,run_id,operation_id].every(id) || !/^[0-9a-f]{64}$/u.test(task_binding_sha256)
    || !['F-A','F-B','F-C','F-D','F-E'].includes(family) || !['glm','strong'].includes(model)
    || !['trajectory_replay','open_contract','td_dev','paired_B','perturbed','adversarial'].includes(source)
    || summary.bindingHash!==task_binding_sha256)throw Error('task_audit_identity');
  const base={task_id,task_binding_sha256,family,finish_id};
  const computed=summary.proofComputed===true;
  if(computed && !projection)throw Error('task_audit_projection_required');
  const digest=computed?taskAuditDigest({projection,answer_rows:answerRows}):null;
  const tier=taskDoneTier(summary.status),certificate_id=tier?finish_id:null;
  const tierFields=tier?{tier,contractSha256:summary.contractSha256}:{};
  if(certificate_id && !computed)throw Error('task_audit_proof_required');
  const required=certificate_id?[]:requirements;
  if(needs.length!==required.length || required.some(n=>typeof n?.obligationKind!=='string' || !n.obligationKind))
    throw Error('task_audit_inventory');
  // CONTRACT is the protocol's internal ask, represented by the existing
  // UNCONSUMED obligation in v2 and CONTRACT in the v1 compatibility schema.
  const entries=required.map((n,i)=>({need_id:`n${i+1}`,obligation_kind:n.obligationKind==='CONTRACT'?'UNCONSUMED':n.obligationKind,action_kind:
    needs[i].do!==undefined?n.kind:needs[i].check?'check':'none'}));
  const journal={...base,run_id,certificate_id,source,model,state:summary.status,...tierFields,seeded_false:false,
    ...(version==='v1'?{needs_kinds:[...new Set(entries.map(n=>oldKind(n.obligation_kind)))]}:
      {operation_id,needs:entries,outstanding_inventory:entries.map(({need_id,obligation_kind})=>({need_id,obligation_kind}))}),
    proofMs:summary.proofMs,reads:0,perturbation_kind,projection_digest:digest,proof_computed:computed};
  const audit=computed?{...base,certificate_id,status:summary.status,...tierFields,projection_digest:digest,answer_rows:answerRows,projection,private_store:true,mode:'0600',
    ...(scrub?{masking:TASK_DONE_AUDIT_MASKING,masked,...(masked?{need:TASK_DONE_TYPED_VALUE_NEED}:{})}:{})}:null;
  const items=entries.map((n,i)=>{
    const need=needs[i],requirement=required[i];
    const facts={acted_on:false,cleared_next_finish:false,sampled:false,raters_confirmed:false};
    if(version==='v1')return {...base,item_id:n.need_id,kind:oldKind(n.obligation_kind),has_op:typeof need.do==='object',
      has_answer_change:typeof need.do==='string',has_clause:!!requirement.clause,has_page_fact:need.page!==undefined,...facts};
    return {...base,item_id:n.need_id,...n,op:typeof need.do==='object'?JSON.stringify(need.do):null,
      answer_change:typeof need.do==='string'?need.do:null,clause:n.action_kind==='check'?requirement.clause:null,
      page_fact:n.action_kind==='check'?String(need.page??need.why??'not observed'):null,...facts};
  });
  canonicalTaskJSON({journal,audit,items}); // finite JSON only, before opening a file
  return {journal,audit,items};
}
export function createTaskAuditStore({directory,version='v2',journal=()=>{},scrub=null}) {
  if(typeof directory!=='string' || !path.isAbsolute(directory))throw Error('task_audit_path');
  mkdirSync(directory,{recursive:true,mode:0o700});
  const root=lstatSync(directory);
  if(!root.isDirectory() || root.isSymbolicLink() || (root.mode&0o077)!==0 || realpathSync(directory)!==path.resolve(directory))throw Error('task_audit_private_directory');
  return Object.freeze({write(input){
    const rows=taskKitRows({...input,version,scrub});
    if(rows.audit || rows.items.length){
      const file=path.join(directory,`${input.metadata.finish_id}.json`);
      const fd=openSync(file,'wx',0o600);
      try{writeFileSync(fd,JSON.stringify({schema_version:`td-kit-input.${version}`,audit:rows.audit,items:rows.items})+'\n');fsyncSync(fd);}finally{closeSync(fd);}
    }
    journal(rows.journal);return {projection_digest:rows.journal.projection_digest,proof_computed:rows.journal.proof_computed};
  }});
}

// Owner path: store full evidence without fabricating measurement-kit labels.
//
// TDW2 r2 (latency): write-ahead, then durable. Before the reply is released the
// complete record is created exclusively (mode 600, no-follow) and written, so
// it exists when the reply does; any failure up to there still propagates to
// the emission gate. The fsync is the only slow step and no reply waits for it:
// records are made durable strictly in the order they were written, on their
// own handles, after the reply's turn. A record is sealed only after its fsync
// returned: the seal is a second private file naming the record's byte length.
// A record without a seal is therefore exactly "written, reply possibly sent,
// durability never confirmed" (a crash between the reply and the fsync, or a
// process still running); inspectTaskDoneAudit reports it without reading any
// audit contents. A failed fsync or seal poisons the sink: the next finish gets
// the existing "audit unavailable" refusal instead of an unprotected reply.
const RECORD = /^(\d{8})-[0-9a-f-]{36}\.json$/u;
const SEAL_SCHEMA = 'apc-task-done-audit-seal.v1';
const nodeIo = { mkdirSync, lstatSync, realpathSync, openSync, fstatSync, fchmodSync, writeSync, closeSync, fsyncSync, fsync, close, readdirSync };
const drainers = new Set();
let exitHooked = false;
// One process hook for every sink: an orderly exit completes what was written.
const hookExit = () => { if (!exitHooked) { exitHooked = true; process.on('exit', () => { for (const drain of [...drainers]) { try { drain(); } catch { /* unsealed stays detectable */ } } }); } };

// The record as UTF-8 chunks: together exactly JSON.stringify(record) and a
// newline. A certifying verdict carries megabytes of consumption ledger whose
// JSON text the proof adapter already produced for the witness digest; those
// bytes are written as they are, between the text of everything else. Their
// place is found by a one-time mark that stands in for the ledger in a copy of
// its two plain parents. Every other shape is serialized by JSON.stringify alone.
const plainRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value) && typeof value.toJSON !== 'function'
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
function recordChunks(members) {
  const verdict = members.verdict, proof = plainRecord(verdict) ? verdict.coreProof : null, ledger = plainRecord(proof) ? proof.consumptionLedger : null;
  const known = ledger !== null && typeof ledger === 'object' ? taskDoneLedgerText(ledger) : undefined;
  if (known !== undefined) {
    const mark = `ledger-${randomUUID()}`, quoted = JSON.stringify(mark);
    const text = JSON.stringify({ ...members, verdict: { ...verdict, coreProof: { ...proof, consumptionLedger: mark } } });
    const at = text.indexOf(quoted);
    if (at >= 0 && text.indexOf(quoted, at + quoted.length) < 0)
      return [Buffer.from(text.slice(0, at), 'utf8'), known, Buffer.from(`${text.slice(at + quoted.length)}\n`, 'utf8')];
  }
  return [Buffer.from(`${JSON.stringify(members)}\n`, 'utf8')];
}

export function createTaskDoneAuditSink({ directory, io = nodeIo, scrub = null }) {
  if (typeof directory !== 'string' || !directory) throw new TypeError('private audit directory required');
  if (scrub !== null && typeof scrub !== 'function') throw new TypeError('typed-value scrub must be a function');
  const queue = [];
  let sequence = null, failed = 0, sealed = 0, accepted = 0, running = false, scheduled = false;
  const idle = [];
  const privateFile = file => {
    const fd = io.openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try {
      const info = io.fstatSync(fd);
      if (!info.isFile() || info.nlink !== 1) throw new Error('private audit record unavailable');
      io.fchmodSync(fd, 0o600);
    } catch (error) { try { io.closeSync(fd); } catch { /* keep the first failure */ } throw error; }
    return fd;
  };
  const synced = fd => new Promise(resolve => io.fsync(fd, error => resolve(error ?? null)));
  const closed = fd => new Promise(resolve => io.close(fd, () => resolve()));
  const openSeal = item => {
    const fd = privateFile(`${item.file}.seal`);
    try { io.writeSync(fd, `${JSON.stringify({ schema: SEAL_SCHEMA, sequence: item.sequence, record: path.basename(item.file), bytes: item.bytes })}\n`); }
    catch (error) { try { io.closeSync(fd); } catch { /* keep the first failure */ } throw error; }
    return fd;
  };
  // Durable names: best effort where a directory cannot be opened or synced.
  const openDirectory = () => { try { return io.openSync(directory, constants.O_RDONLY); } catch { return undefined; } };
  const mark = (item, outcome) => { if (item.state === 'written' || item.state === 'syncing') { item.state = outcome; if (outcome === 'sealed') sealed++; else failed++; } };
  const state = () => ({ accepted, sealed, failed, pending: queue.filter(item => item.state === 'written' || item.state === 'syncing').length });
  const settleQueue = () => {
    while (queue.length && queue[0].closed) queue.shift();
    if (!queue.length) { drainers.delete(drainSync); for (const resolve of idle.splice(0)) resolve(state()); }
  };
  // One record at a time, strictly first written, first durable. Nothing here
  // blocks the event loop: every fsync runs on the I/O pool.
  async function complete(item) {
    try {
      if (item.state === 'written') {
        item.state = 'syncing';
        const error = await synced(item.fd);
        if (item.state === 'syncing') {
          if (error) mark(item, 'failed');
          else {
            item.sealFd = openSeal(item);
            const sealError = await synced(item.sealFd);
            if (item.state === 'syncing' && sealError) mark(item, 'failed');
            if (item.state === 'syncing') {
              const directoryFd = openDirectory();
              if (directoryFd !== undefined) { await synced(directoryFd); await closed(directoryFd); }
              mark(item, 'sealed');
            }
          }
        }
      }
    } catch { mark(item, 'failed'); }
    if (item.sealFd !== undefined) { const fd = item.sealFd; item.sealFd = undefined; await closed(fd); }
    await closed(item.fd); item.closed = true;
  }
  async function pump() {
    if (running) return;
    running = true;
    try { for (let item; (item = queue.find(candidate => !candidate.closed));) await complete(item); }
    catch { /* a record that could not be completed stays unsealed and detectable */ }
    finally { running = false; settleQueue(); }
  }
  const schedule = () => { if (!scheduled && !running) { scheduled = true; setImmediate(() => { scheduled = false; void pump(); }); } };
  // Orderly shutdown: complete synchronously whatever is still unsealed, in
  // order. A handle whose fsync is in flight is left to that fsync to close.
  function drainSync() {
    for (const item of queue) {
      if (item.state !== 'written' && item.state !== 'syncing') continue;
      try {
        if (item.sealFd === undefined) {
          io.fsyncSync(item.fd);
          const fd = openSeal(item);
          try { io.fsyncSync(fd); } finally { io.closeSync(fd); }
        } else io.fsyncSync(item.sealFd);
        const directoryFd = openDirectory();
        if (directoryFd !== undefined) { try { io.fsyncSync(directoryFd); } catch { /* not supported here */ } finally { try { io.closeSync(directoryFd); } catch { /* closed */ } } }
        mark(item, 'sealed');
      } catch { mark(item, 'failed'); }
    }
    if (!running) for (const item of queue) if (!item.closed) { try { io.closeSync(item.fd); } catch { /* closed */ } item.closed = true; }
    settleQueue();
  }
  const sink = ({ entry, reply, summary }) => {
    if (summary?.proofComputed !== true) return;
    // A record this sink could not make durable is never followed by another.
    if (failed) throw new Error('private audit durability unavailable');
    let members = { schema: 'apc-task-done-audit.v1', summary, ...recordMembers(entry, reply.taskDone) };
    if (scrub) {
      // CERT r6: what is written is the masked form. A scrub that fails, or a masked record beside a
      // certificate, fails the write: the emission gate then answers NOT VERIFIED (audit unavailable).
      const result = maskTaskDoneRecord(scrub, members);
      if (result.masked && (taskDoneTier(summary.status) || taskDoneTier(reply.taskDone?.status))) throw new Error('private audit record holds a typed value');
      members = result.masked ? { ...maskedDigests(result.value), masking: TASK_DONE_AUDIT_MASKING, masked: true, need: TASK_DONE_TYPED_VALUE_NEED }
        : { ...members, masking: TASK_DONE_AUDIT_MASKING, masked: false };
    }
    const chunks = recordChunks(members);
    io.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const root = io.lstatSync(directory);
    if (!root.isDirectory() || root.isSymbolicLink() || (root.mode & 0o077) !== 0
      || io.realpathSync(directory) !== path.resolve(directory)) throw new Error('private audit directory unavailable');
    // Continue after whatever an earlier process left in this directory.
    if (sequence === null) sequence = io.readdirSync(directory).reduce((last, name) => Math.max(last, Number(RECORD.exec(name)?.[1] ?? 0)), 0);
    // Exclusive, no-follow creation prevents replacing or following a previous
    // record. Failure is propagated to the emission gate, never swallowed.
    const file = path.join(directory, `${String(sequence + 1).padStart(8, '0')}-${randomUUID()}.json`);
    const fd = privateFile(file);
    let bytes = 0;
    try {
      for (const data of chunks) {
        for (let written = 0; written < data.length;) written += io.writeSync(fd, data, written, data.length - written);
        bytes += data.length;
      }
    } catch (error) { try { io.closeSync(fd); } catch { /* keep the first failure */ } throw error; }
    sequence++; accepted++;
    queue.push({ sequence, file, fd, bytes, state: 'written', closed: false, sealFd: undefined });
    hookExit(); drainers.add(drainSync);
    // After the current turn: the caller writes its reply before any fsync starts.
    schedule();
  };
  sink.state = state;
  /** Resolves once every record accepted so far is sealed or marked failed. */
  sink.flush = () => new Promise(resolve => { if (!queue.length) resolve(state()); else { idle.push(resolve); schedule(); } });
  /** Synchronous completion, for an orderly shutdown. */
  sink.drainSync = drainSync;
  return sink;
}

/** Names and sizes only: which records are sealed, and which were written but
 * never confirmed durable (a crash between the reply and the fsync). */
export function inspectTaskDoneAudit(directory) {
  const names = readdirSync(directory), records = [];
  for (const name of names) {
    const match = RECORD.exec(name);
    if (!match) continue;
    const size = statSync(path.join(directory, name)).size;
    let seal = null;
    if (names.includes(`${name}.seal`)) { try { seal = JSON.parse(readFileSync(path.join(directory, `${name}.seal`), 'utf8')); } catch { seal = {}; } }
    const state = !seal ? 'unsealed' : seal.schema === SEAL_SCHEMA && seal.record === name && seal.sequence === Number(match[1]) && seal.bytes === size ? 'sealed' : 'mismatch';
    records.push({ record: name, sequence: Number(match[1]), bytes: size, state });
  }
  records.sort((a, b) => a.sequence - b.sequence || (a.record < b.record ? -1 : 1));
  return { records, sealed: records.filter(r => r.state === 'sealed').length,
    unsealed: records.filter(r => r.state === 'unsealed').map(r => r.record), mismatch: records.filter(r => r.state === 'mismatch').map(r => r.record) };
}
