import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';
export async function promptAccessKey(input=process.stdin, output=process.stderr) {
  if (!input.isTTY) { let value=''; for await (const chunk of input) { value += chunk; if (value.length > 4096) throw Error('Key is too long.'); } return value.trim(); }
  output.write('Paste the key from your email to continue: ');
  const muted = new Writable({write(_chunk,_encoding,callback) { callback(); }});
  const rl = createInterface({input,output:muted,terminal:true});
  try { return await new Promise((resolve,reject) => { rl.once('close',()=>reject(Error('Input cancelled.'))); rl.question('',answer=>resolve(answer.trim())); }); }
  finally { rl.close(); output.write('\n'); }
}
