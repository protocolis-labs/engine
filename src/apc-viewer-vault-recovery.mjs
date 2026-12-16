// Public KDF salts from encrypted, path-scoped backup headers. No decryption or
// password handling happens here. The browser still authenticates a full KDBX.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { brokerStateRoot } from './apc-broker-binding.mjs';
const k = createRequire(import.meta.url)('kdbxweb');
export function vaultRecoverySalts(binding, env) {
  const target = path.resolve(binding.vaultPath), root = brokerStateRoot({ env });
  const name = path.basename(target), digest = createHash('sha256').update(target).digest('hex');
  const directory = target.startsWith(root + path.sep) ? path.dirname(target) : path.join(root, 'backups', name, digest);
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`^${escaped}\\.[0-9a-z]+\\.bak$`);
  const salts = new Set();
  let files;
  try { files = fs.readdirSync(directory).filter(n => pattern.test(n)).map(n => path.join(directory,n))
    .filter(p => fs.lstatSync(p).isFile() && !fs.lstatSync(p).isSymbolicLink())
    .sort((a,b) => fs.statSync(b).mtimeMs-fs.statSync(a).mtimeMs).slice(0,10); }
  catch { return { salts: [] }; }
  for (const file of files) {
    try {
      const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
      let bytes;
      try { bytes=Buffer.alloc(Math.min(fs.fstatSync(fd).size,65536));fs.readSync(fd,bytes,0,bytes.length,0); }
      finally { fs.closeSync(fd); }
      const header=k.KdbxHeader.read(new k.BinaryStream(new Uint8Array(bytes).buffer));
      const salt=header.kdfParameters?.get('S');
      if(salt instanceof ArrayBuffer && salt.byteLength===32)salts.add(Buffer.from(salt).toString('base64'));
    } catch { /* malformed/non-KDBX backup is not a recovery candidate */ }
  }
  return { salts: [...salts] };
}
