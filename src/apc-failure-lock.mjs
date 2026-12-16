// Account-history mutations share one process-identity lock. Age is never liveness.
import {promises as fs, constants} from 'node:fs';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
const exec = promisify(execFile);
const alive = pid => {try {process.kill(pid,0);return true;}catch(e){return e.code!=='ESRCH';}};
export async function failureProcessStart(pid) {
  if (process.platform === 'linux') {
    try {const text=await fs.readFile(`/proc/${pid}/stat`,'utf8');return `proc:${text.slice(text.lastIndexOf(')')+2).split(' ')[19]}`;}catch{return null;}
  }
  if (process.platform === 'darwin') {
    try {const {stdout}=await exec('/bin/ps',['-p',String(pid),'-o','lstart=','-o','comm='],{env:{LC_ALL:'C',TZ:'UTC',PATH:'/usr/bin:/bin'},timeout:1000,maxBuffer:4096});return stdout.trim() ? `ps:${stdout.trim()}` : null;}catch{return pid === process.pid ? `self:${performance.timeOrigin}` : null;}
  }
  return pid === process.pid ? `self:${performance.timeOrigin}` : null;
}
async function ownerAt(file) {
  let h;
  try {
    h=await fs.open(file,constants.O_RDONLY|(constants.O_NOFOLLOW??0));const s=await h.stat();
    if(!s.isFile()||![1,2].includes(s.nlink)||s.size>4096||process.getuid&&s.uid!==process.getuid()||process.platform!=='win32'&&(s.mode&0o777)!==0o600)return null;
    const text=await h.readFile('utf8');let owner;try{owner=JSON.parse(text);}catch{return null;}
    const pid=typeof owner==='number'?owner:owner?.pid;
    if(s.nlink===2) {
      // Publication can die after link(pid.tmp, pid) and before unlink(tmp).
      // Only this exact private, same-inode pair is still an ownership record.
      if(path.basename(file)!=='pid')return null;
      const names=(await fs.readdir(path.dirname(file))).filter(name=>new RegExp(`^pid\\.tmp-${pid}-[a-f0-9]{12}$`,'u').test(name));
      let matches=0;
      for(const name of names) {const staged=await fs.lstat(path.join(path.dirname(file),name)).catch(()=>null);if(staged?.isFile()&&!staged.isSymbolicLink()&&same(s,staged))matches++;}
      if(matches!==1||(await h.stat()).nlink!==2)return null;
    }
    if(owner&&typeof owner==='object'&&owner.released!==undefined&&owner.released!==0&&owner.released!==1)return null;
    return Number.isSafeInteger(pid)&&pid>0?{pid,start:typeof owner?.start==='string'?owner.start:null,released:owner?.released===1,text}:null;
  }catch{return null;}finally{await h?.close();}
}
const differs=(a,b)=>a&&b&&a.split(':')[0]===b.split(':')[0]&&a!==b;
const same=(a,b)=>a&&b&&a.dev===b.dev&&a.ino===b.ino;
// A pid alone does not say which of its rolled segments is still open.
// One marker per writer is updated only by the asynchronous roll path.
export async function liveFailureSegments(root) {
  const open = new Set();
  for (const name of await fs.readdir(root).catch(() => [])) {
    const match = /^\.failure-log-open-([1-9]\d*)-([a-f0-9]{8})$/u.exec(name);
    if (!match || !alive(Number(match[1]))) continue;
    let handle;
    try {
      handle = await fs.open(path.join(root,name),constants.O_RDONLY|(constants.O_NOFOLLOW??0));
      const st=await handle.stat();
      if (!st.isFile() || st.nlink!==1 || st.size>256 || process.getuid&&st.uid!==process.getuid()
        || process.platform!=='win32'&&(st.mode&0o777)!==0o600) continue;
      const text=await handle.readFile('utf8'), segment=text.trim();
      if (text!==`${segment}\n` || !new RegExp(`^seg-\\d{8}-[a-f0-9]{8}-${match[1]}-${match[2]}-\\d+\\.jsonl$`,'u').test(segment)) continue;
      open.add(segment);open.add(segment.replace(/\.jsonl$/u,'.phrase.jsonl'));
    } catch {} finally {await handle?.close();}
  }
  return open;
}
const ownerMissing=lock=>fs.lstat(path.join(lock,'pid')).then(()=>false,error=>error.code==='ENOENT');
async function reap(lock, stat, owner) {
  // Unique claims carry identity in their names, so a killed reaper cannot
  // leave an ownerless permanent claim. If two arrive together both may retry.
  const start = await failureProcessStart(process.pid);
  const scheme = start?.split(':')[0] ?? 'none';
  const stamp = createHash('sha256').update(start ?? '').digest('hex').slice(0, 16);
  const name = `.reap-${process.pid}-${scheme}-${stamp}-${randomBytes(6).toString('hex')}`;
  const claim = path.join(lock, name);
  try { await fs.mkdir(claim, {mode: 0o700}); } catch { return; }
  let moved = null;
  try {
    if (!same(stat, await fs.lstat(lock).catch(() => null))) return;
    for (const other of await fs.readdir(lock)) {
      if (other === name || other === 'pid') continue;
      if (other === 'retiring') {
        const fence = await fs.lstat(path.join(lock, other)).catch(() => null);
        if (fence?.isDirectory() && !fence.isSymbolicLink()) continue;
        return;
      }
      const match = /^\.reap-(\d+)-(proc|ps|self|none)-([a-f0-9]{16})-[a-f0-9]{12}$/u.exec(other);
      if (!match) {
        if (/^pid\.tmp-\d+-[a-f0-9]{12}$/u.test(other)) {
          const staged = await ownerAt(path.join(lock, other));
          if (staged && !staged.released && alive(staged.pid) && !differs(staged.start, await failureProcessStart(staged.pid))) return;
          continue;
        }
        return; // Unknown metadata never proves a holder dead.
      }
      const pid = Number(match[1]), live = alive(pid);
      const current = live ? await failureProcessStart(pid) : null;
      const reused = current && current.split(':')[0] === match[2]
        && createHash('sha256').update(current).digest('hex').slice(0, 16) !== match[3];
      if (live && !reused) return;
      await fs.rmdir(path.join(lock, other)).catch(() => {});
    }
    const current = await ownerAt(path.join(lock, 'pid'));
    if (owner) {
      if (!current || current.text !== owner.text) return;
      const identity = alive(current.pid) ? await failureProcessStart(current.pid) : null;
      if (!current.released && alive(current.pid) && !differs(current.start, identity)) return;
    } else if (current || !await ownerMissing(lock) || Date.now() - stat.mtimeMs < 250) return;
    // Move the complete dead directory while our claim still protects it.
    // A successor can then acquire the original path, which we never unlink.
    const tombstone = `${lock}.dead-${process.pid}-${randomBytes(6).toString('hex')}`;
    await fs.rename(lock, tombstone); moved = tombstone;
  } finally {
    if (moved) await fs.rm(moved, {recursive: true, force: true}).catch(() => {});
    else await fs.rmdir(claim).catch(() => {});
  }
}
export async function withFailureAccountLock(root,run, name = '.account-sites-lock') {
  const start = await failureProcessStart(process.pid);
  const text=JSON.stringify({pid:process.pid,start,instance:performance.timeOrigin,token:randomBytes(8).toString('hex'),released:0});
  const lock=path.join(root,name);let stat;
  for(let attempt=0;attempt<100;attempt++) {
    try {
      await fs.mkdir(lock,{mode:0o700}); stat=await fs.lstat(lock); break;
    } catch(e) {
      if(e.code!=='EEXIST')throw e;
      const seen=await fs.lstat(lock).catch(()=>null);
      if(seen?.isDirectory()&&!seen.isSymbolicLink()) {
        const owner=await ownerAt(path.join(lock,'pid'));
        if(owner) {
          const start=alive(owner.pid)?await failureProcessStart(owner.pid):null;
          if(owner.released||!alive(owner.pid)||differs(owner.start,start))await reap(lock,seen,owner);
        } else if(Date.now()-seen.mtimeMs>=250 && await ownerMissing(lock)) await reap(lock,seen,null);
      }
      await new Promise(resolve=>setTimeout(resolve,10));
    }
  }
  if(!stat)throw Object.assign(new Error(),{code:'EBUSY'});
  const temporary=path.join(lock,`pid.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  try {
    // An incomplete record is never visible at the ownership name. Link cannot
    // replace a successor; inode checks fence a holder delayed beyond the grace.
    await fs.writeFile(temporary,text,{flag:'wx',mode:0o600});
    if(!same(stat,await fs.lstat(lock).catch(()=>null)))throw Object.assign(new Error(),{code:'EBUSY'});
    await fs.link(temporary,path.join(lock,'pid'));
    await fs.unlink(temporary);
    if((await fs.readdir(lock)).some(name=>name.startsWith('.reap-')) || !same(stat,await fs.lstat(lock).catch(()=>null)))
      throw Object.assign(new Error(),{code:'EBUSY'});
    return await run();
  }finally {
    // The unique staging name belongs to this acquisition even if publication
    // resumed inside a successor directory. Only owner mutation is inode-fenced.
    await fs.unlink(temporary).catch(()=>{});
    // A reaper that observed the pre-publication directory owns its claim until
    // rename completes. Wait for it, then fence our release with a live claim
    // of our own; no cleanup can follow the pathname into a successor inode.
    const scheme=start?.split(':')[0]??'none';
    const stamp=createHash('sha256').update(start??'').digest('hex').slice(0,16);
    const releaseName=`.reap-${process.pid}-${scheme}-${stamp}-${randomBytes(6).toString('hex')}`;
    let releaseClaim=false,moved=null;
    try {
      if(same(stat,await fs.lstat(lock).catch(()=>null))) {
        await fs.mkdir(path.join(lock,releaseName),{mode:0o700});releaseClaim=true;
        for(let n=0;n<100;n++) {
          if(!same(stat,await fs.lstat(lock).catch(()=>null)))break;
          const others=(await fs.readdir(lock)).filter(name=>name.startsWith('.reap-')&&name!==releaseName);
          if(others.length) { await new Promise(resolve=>setTimeout(resolve,10));continue; }
          const owner=await ownerAt(path.join(lock,'pid'));
          if(owner && owner.text!==text)break;
          const tombstone=`${lock}.dead-${process.pid}-${randomBytes(6).toString('hex')}`;
          await fs.rename(lock,tombstone);moved=tombstone;break;
        }
      }
    }finally {
      if(moved)await fs.rm(moved,{recursive:true,force:true}).catch(()=>{});
      else if(same(stat,await fs.lstat(lock).catch(()=>null))) {
        // Relinquish through the opened owner inode, never a pathname unlink
        // that could follow a stalled reaper's rename into a successor. One
        // byte leaves valid JSON even on a short write or an interrupted exit.
        for(const file of [path.join(lock,'pid'),temporary]) {
          let owner;
          try {
            owner=await fs.open(file,constants.O_RDWR|(constants.O_NOFOLLOW??0));
            const opened=await owner.stat();
            if(opened.isFile()&&opened.nlink<=2&&(await owner.readFile('utf8'))===text)
            await owner.write(Buffer.from('1'),0,1,Buffer.byteLength(text.slice(0,text.indexOf('"released":0')+'"released":'.length)));
          }catch{}finally{await owner?.close();}
        }
      }
      // The unique claim is ours even when a stalled publication/reaper race
      // created it in a successor directory. Only owner mutation is inode-fenced.
      if(releaseClaim&&!moved)await fs.rmdir(path.join(lock,releaseName)).catch(()=>{});
    }
  }
}
