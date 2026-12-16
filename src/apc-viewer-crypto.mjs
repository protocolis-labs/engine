// Same-machine acceleration for the already-hashed KDBX composite key. The
// plaintext master password never enters this endpoint. No input is logged.
import argon2 from 'argon2';
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { brokerStateRoot } from './apc-broker-binding.mjs';
const k=createRequire(import.meta.url)('kdbxweb');
const error=(status,message)=>Object.assign(new Error(message),{status});
let activeHashes=0;
const decode=s=>typeof s==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(s)?Buffer.from(s,'base64'):null;
export async function nativeVaultHash(input){
 const password=decode(input?.password),salt=decode(input?.salt);
 const {memory,iterations,length,parallelism,type,version}=input??{};
 if(!password||!salt||length!==32||![0,2].includes(type)||![16,19].includes(version)||
   !Number.isInteger(memory)||memory<8||memory>262144||!Number.isInteger(iterations)||iterations<1||iterations>1000||
   !Number.isInteger(parallelism)||parallelism<1||parallelism>16||memory<8*parallelism||memory*iterations>16777216)throw error(400,'Invalid local vault hash request.');
 if(activeHashes>=2)throw error(429,'Local vault encryption is busy. Try again.');
 activeHashes++;
 try{return await argon2.hash(password,{salt,memoryCost:memory,timeCost:iterations,hashLength:32,parallelism,type:type===0?argon2.argon2d:argon2.argon2id,version,raw:true});}
 finally{activeHashes--;password.fill(0);salt.fill(0);}
}
function header(bytes){return k.KdbxHeader.read(new k.BinaryStream(new Uint8Array(bytes).buffer));}
function params(h){const p=h.kdfParameters;const number=v=>typeof v==='number'?v:v?.value;const uuid=Buffer.from(p.get('$UUID')).toString('base64');
 return {salt:Buffer.from(p.get('S')).toString('base64'),memory:number(p.get('M'))/1024,iterations:number(p.get('I')),length:32,parallelism:number(p.get('P')),type:uuid===k.Consts.KdfId.Argon2d?0:uuid===k.Consts.KdfId.Argon2id?2:-1,version:p.get('V')};}
function authenticated(bytes,h,key){
 const prefix=bytes.subarray(0,h.endPos),hash=createHash('sha256').update(prefix).digest();
 if(!timingSafeEqual(hash,bytes.subarray(h.endPos,h.endPos+32)))return false;
 const seed=Buffer.concat([Buffer.from(h.masterSeed),key,Buffer.from([1])]);
 const hmacKey=createHash('sha512').update(seed).digest();
 const blockKey=createHash('sha512').update(Buffer.alloc(8,255)).update(hmacKey).digest();
 const actual=createHmac('sha256',blockKey).update(prefix).digest();
 seed.fill(0);hmacKey.fill(0);blockKey.fill(0);
 return timingSafeEqual(actual,bytes.subarray(h.endPos+32,h.endPos+64));
}
export async function recoverVaultNative(binding,input,env){
 if(!decode(input?.password)||typeof input?.revision!=='string'||! /^[a-f0-9]{64}$/.test(input.revision))throw error(400,'Invalid vault recovery request.');
 const bytes=fs.readFileSync(binding.vaultPath);
 if(createHash('sha256').update(bytes).digest('hex')!==input.revision)throw error(409,'The vault changed. Reopen before recovery.');
 const current=header(bytes),root=brokerStateRoot({env}),name=path.basename(binding.vaultPath);
 const directory=path.resolve(binding.vaultPath).startsWith(root+path.sep)?path.dirname(binding.vaultPath):path.join(root,'backups',name,createHash('sha256').update(path.resolve(binding.vaultPath)).digest('hex'));
 const escaped=name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');const pattern=new RegExp(`^${escaped}\\.[0-9a-z]+\\.bak$`);
 let names;try{names=fs.readdirSync(directory);}catch{names=[];}
 const files=names.filter(n=>pattern.test(n)).map(n=>path.join(directory,n)).filter(p=>fs.lstatSync(p).isFile()&&!fs.lstatSync(p).isSymbolicLink()).sort((a,b)=>fs.statSync(b).mtimeMs-fs.statSync(a).mtimeMs).slice(0,3);
 const backups=files.flatMap(file=>{try{const stat=fs.statSync(file);if(stat.size>32*1024*1024)return [];const data=fs.readFileSync(file);return [{data,header:header(data),modified:stat.mtime.toISOString()}];}catch{return [];}});
 // Legacy files and their backups have no marker. A typed password change
 // starts a new generation in the same publication as the new credentials.
 // Never admit an earlier generation as the current vault on a failed unlock.
 const generation = current.publicCustomData?.get('apc.viewer-key-generation.v1');
 const eligible = backups.filter(b => (generation === undefined || (typeof generation === 'string' && /^[a-f0-9]{32}$/u.test(generation)))
   && b.header.publicCustomData?.get('apc.viewer-key-generation.v1') === generation);
 const salts=[...new Set(eligible.map(b=>params(b.header).salt))];
 for(const salt of salts){let key;try{key=await nativeVaultHash({...params(current),password:input.password,salt});if(authenticated(bytes,current,key))return {data:bytes.toString('base64'),key:key.toString('base64'),source:'current'};}finally{key?.fill(0);}}
 for(const backup of eligible){let key;try{key=await nativeVaultHash({...params(backup.header),password:input.password});if(authenticated(backup.data,backup.header,key))return {data:backup.data.toString('base64'),key:key.toString('base64'),source:'backup',modified:backup.modified};}finally{key?.fill(0);}}
 throw error(422,'The password and key file did not open the current vault or its recent backups.');
}
