// Tier branding is downstream of the proof backend's own brand gate. This
// adapter supplies no page predicates and cannot turn admission into proof.
import { createHash } from 'node:crypto';
import { deepFreeze } from './task-binding.mjs';
import { TASK_DONE_STATUS, TASK_DONE_TIERS } from './task-reply-codec.mjs';
import { createTaskProof, projectDone as projectCoreDone } from './task-proof.mjs';
import { TASK_PROOF_REGISTRY } from './task-proof-registry.mjs';
const unavailable=why=>deepFreeze({status:TASK_DONE_STATUS.open,outstanding:[],inventoryComplete:false,why});
const validNeed=n=>typeof n?.requirementId==='string'&&!!n.requirementId&&typeof n.need==='string'&&!!n.need;
const coreStatus='VERIFIED-DONE';

// TDW2 r2 (latency). The core's inventories and consumption ledger are frozen
// plain data in which a few thousand channel objects are shared by every
// entry that inherits them. These helpers produce exactly what structuredClone
// and deepFreeze produce for such data, visiting each shared object once;
// anything that is not plain data takes the original route.
const UNPLAIN=Symbol('unplain');
function plainCopy(root) {
  const copies=new Map();
  const copy=value=>{
    if(value===null||typeof value!=='object'){if(typeof value==='function'||typeof value==='symbol')throw UNPLAIN;return value;}
    const done=copies.get(value);
    if(done!==undefined)return done;
    let out;
    if(Array.isArray(value)){
      const size=value.length,keys=Object.keys(value);
      // Dense and without named fields: integer keys come first, ascending.
      if(keys.length!==size||(size>0&&keys[size-1]!==String(size-1)))throw UNPLAIN;
      out=new Array(size);copies.set(value,out);
      for(let i=0;i<size;i++)out[i]=copy(value[i]);
    }else{
      const prototype=Object.getPrototypeOf(value);
      if(prototype!==Object.prototype&&prototype!==null)throw UNPLAIN;
      out={};copies.set(value,out);
      for(const key of Object.keys(value)){if(key==='__proto__')throw UNPLAIN;out[key]=copy(value[key]);}
    }
    return out;
  };
  try{return copy(root);}
  catch(error){if(error!==UNPLAIN)throw error;return structuredClone(root);}
}
// The ledger's JSON text runs to megabytes. It is produced once, for the
// witness digest, and the private audit sink writes the same bytes instead of
// serializing the ledger a second time.
const ledgerTexts=new WeakMap();
/** UTF-8 bytes of JSON.stringify(ledger) for a frozen ledger whose witness this module computed; otherwise undefined.
 * The buffer is the one that was hashed: shared, never copied, and read-only by contract. */
export const taskDoneLedgerText=ledger=>ledgerTexts.get(ledger);
/** The witness of a proof's evidence: sha256 of JSON.stringify of its five members, in this order (the bytes the
 * proof adapter hashes below, in three parts). The private audit sink takes a masked record's witness with this
 * same function, so a record's witness is always the digest of the evidence the record holds (CERT r6). */
export const taskDoneWitnessSha256=evidence=>createHash('sha256').update(JSON.stringify({certificate:evidence.certificate,
  consumptionLedger:evidence.consumptionLedger,receipts:evidence.receipts,closure:evidence.closure,registry:evidence.registry})).digest('hex');
// Proof records this module has already frozen through every reference.
const frozenProofs=new WeakSet();
const freezeAround=(value,frozen)=>{
  if(value&&typeof value==='object'&&value!==frozen&&!frozenProofs.has(value)){for(const child of Object.values(value))freezeAround(child,frozen);Object.freeze(value);}
  return value;
};

// The registry is fixed when the ports are constructed: the shipped one for the owner, or the
// one a test passes. Nothing read later (a settings file, the environment, a command) selects it.
function coreBackend({registry=TASK_PROOF_REGISTRY,admitFreshness}={}) {
  const core=createTaskProof({registry,admitFreshness});

  const records=new WeakMap();
  return Object.freeze({
    prove(contract,binding,projection,freshnessFacts,runtimeFacts) {
      const result=core.proveTask(contract,binding,projection,freshnessFacts,runtimeFacts);
      // This is the core's own throwing brand gate, never a status inference.
      const projected=projectCoreDone(result);
      const tier=runtimeFacts?.admissionTier;
      const needs=Array.isArray(result?.needs)?result.needs:[];
      const open={status:TASK_DONE_STATUS.open,outstanding:plainCopy(needs),
        inventoryComplete:needs.length>0&&needs.every(validNeed)};
      if(projected.status!==coreStatus)return deepFreeze(open);
      if(!TASK_DONE_TIERS.includes(tier)||!Array.isArray(projected.answer))return unavailable('invalid core answer');
      const answer=projected.answer.map(row=>Array.isArray(row?.cells)?row.cells.map(cell=>cell.value):null);
      if(answer.some(row=>!Array.isArray(row)||!row.length||row.some(value=>typeof value!=='string')))
        return unavailable('invalid core answer rows');
      // The public receipt remains within task-reply's existing byte ceiling.
      // Full values, receipt joins, closure facts and the core proof remain in
      // the private audit metadata; the short digest identifies that witness.
      const evidence={certificate:projected,consumptionLedger:result.consumptionLedger??[],
        receipts:structuredClone(projection?.presentation??null),closure:structuredClone(projection?.coverage??null),
        registry:{version:registry.families[contract.family].version,
          fixturesDigest:registry.families[contract.family].fixturesDigest}};
      // Member by member this is JSON.stringify(evidence): every member is
      // defined. The digest is taken over the same UTF-8 bytes, in three parts.
      const ledgerJSON=JSON.stringify(evidence.consumptionLedger);
      const ledgerText=ledgerJSON===undefined?undefined:Buffer.from(ledgerJSON,'utf8');
      const witnessSha256=ledgerText===undefined?taskDoneWitnessSha256(evidence)
        :createHash('sha256').update(`{"certificate":${JSON.stringify(evidence.certificate)},"consumptionLedger":`).update(ledgerText)
          .update(`,"receipts":${JSON.stringify(evidence.receipts)},"closure":${JSON.stringify(evidence.closure)},"registry":${
            JSON.stringify(evidence.registry)}}`).digest('hex');
      const receiptCount=Array.isArray(projection?.presentation?.receipts)?projection.presentation.receipts.length:0;
      const certificate={status:TASK_DONE_STATUS[tier],answer,
        proof:`CLOSED; ${receiptCount} receipts; witness ${witnessSha256.slice(0,16)}`};
      // The core's branded verdict already holds its ledger deeply frozen.
      const verdict=freezeAround({status:TASK_DONE_STATUS[tier],tier,outstanding:[],inventoryComplete:true,
        coreProof:{...evidence,witnessSha256}},result.consumptionLedger);
      frozenProofs.add(verdict.coreProof);
      const ledger=verdict.coreProof.consumptionLedger;
      if(ledgerText!==undefined&&ledger!==null&&typeof ledger==='object'&&Object.isFrozen(ledger))ledgerTexts.set(ledger,ledgerText);
      records.set(verdict,{result,certificate});

      return verdict;
    },
    projectDone(verdict) {
      const record=records.get(verdict);
      if(!record)return null;
      const projected=projectCoreDone(record.result);
      return projected.status===coreStatus?record.certificate:null;
    },
  });
}

// A supplied prove/projectDone pair remains the existing test seam. Host wiring
// supplies {registry, admitFreshness}; only that path constructs the real core.
const certificateShape=certificate=>Array.isArray(certificate?.answer)&&certificate.answer.length>0
  &&certificate.answer.every(row=>Array.isArray(row)&&row.length>0&&row.every(value=>typeof value==='string'))
  &&typeof certificate.proof==='string'&&certificate.proof.trim().length>0&&!/[\r\n]/u.test(certificate.proof);
export function createTaskDoneProofPorts(backendOrOptions=null) {
  const certificates=new WeakMap();
  const usesCore=backendOrOptions&&typeof backendOrOptions==='object'
    &&!('prove' in backendOrOptions)&&!('projectDone' in backendOrOptions);
  const backend=usesCore?coreBackend(backendOrOptions):backendOrOptions;
  const ready=backend && typeof backend.prove==='function' && typeof backend.projectDone==='function';
  return Object.freeze({
    prove(contract,binding,projection,freshnessFacts,runtimeFacts) {
      if(!ready)return unavailable('proof integration unavailable');
      const tier=runtimeFacts?.admissionTier;
      if(!TASK_DONE_TIERS.includes(tier))return unavailable('invalid admission tier');
      try {
        const result=backend.prove(contract,binding,projection,freshnessFacts,runtimeFacts);
        // Neither a passing status nor an empty outstanding array is a witness.
        // In particular the core throws, rather than returning null, on forgery.
        const certificate=backend.projectDone(result);
        if(!certificate)return freezeAround({status:TASK_DONE_STATUS.open,
          outstanding:plainCopy(Array.isArray(result?.outstanding)?result.outstanding:[]),
          inventoryComplete:result?.inventoryComplete===true,
          ...(result?.coreProof?{coreProof:result.coreProof}:{})});
        if(result?.tier!==tier || certificate.status!==TASK_DONE_STATUS[tier]
          || Object.keys(certificate).some(key=>!['status','answer','proof'].includes(key))
          // CORE-4 (director, 11 Oct 2026): the byte bound never turns a passed proof into NOT VERIFIED here.
          // The certificate's shape is checked; its size is the terminal's, which delivers a certificate past the bound in
          // the answer-name form (and refuses for size only what fits no form).
          || !certificateShape(certificate))return freezeAround({...unavailable('invalid proof tier or certificate'),
            ...(result?.coreProof?{coreProof:result.coreProof}:{})});
        const verdict=freezeAround({status:TASK_DONE_STATUS[tier],tier,outstanding:[],inventoryComplete:true,
          ...(result?.coreProof?{coreProof:result.coreProof}:{})});
        certificates.set(verdict,{certificate:deepFreeze(structuredClone(certificate)),result});
        return verdict;
      } catch {return unavailable('proof backend or brand unavailable');}
    },
    projectDone(verdict) {
      const record=certificates.get(verdict);
      if(!record)return null;
      if(!usesCore)return record.certificate;
      try {
        // Preserve the core's live generation check at the final boundary.
        const current=backend.projectDone(record.result);
        return JSON.stringify(current)===JSON.stringify(record.certificate)?record.certificate:null;
      } catch {return null;}
    },
  });
}
