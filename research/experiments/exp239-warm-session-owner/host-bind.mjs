// Host-only endpoint/client. Not imported by the agent command parser or help.
import { createServer, createConnection } from 'node:net';
import { rmdirSync, chmodSync, unlinkSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { chooseBrokerRelayEndpoint, isBrokerRelaySocketPath } from '../../../src/apc-broker-relay.mjs';
// The owner's own socket, kept private as the broker relay keeps its own (same mode, same removal).
const secureOwnerSocket=socketPath=>{if(process.platform!=='win32')chmodSync(socketPath,0o600);};
const removeOwnerSocket=socketPath=>{if(process.platform!=='win32')unlinkSync(socketPath);};
const LIMIT=64*1024;
export function handleHostBinding(binding,request) {
  if(!request || typeof request!=='object' || Array.isArray(request))throw Error('host_request_invalid');
  const keys=Object.keys(request);
  if(request.op==='bindTask' && keys.length===2 && keys.includes('binding'))return binding.bind(request.binding);
  if(keys.length!==1)throw Error('host_request_invalid');
  if(request.op==='releaseTask')return binding.release();
  if(request.op==='taskBinding')return {ok:true,...binding.read()};
  throw Error('host_request_invalid');
}
export async function startHostBindingEndpoint({binding,choose=chooseBrokerRelayEndpoint,settings=null}={}) {
  const endpoint=choose();
  if(!endpoint || !isBrokerRelaySocketPath(endpoint.socketPath))throw Error('host_endpoint_unavailable');
  const sockets=new Set();let closed=false;
  const server=createServer(socket=>{
    sockets.add(socket);socket.once('close',()=>sockets.delete(socket));socket.on('error',()=>{});
    let buffer='',replied=false;
    const send=reply=>{if(replied)return;replied=true;socket.end(`${JSON.stringify(reply)}\n`);};
    socket.setEncoding('utf8');socket.setTimeout(5000,()=>{send({ok:false,code:'host_timeout'});socket.destroy();});
    socket.on('data',chunk=>{
      if(replied)return;buffer+=chunk;
      if(Buffer.byteLength(buffer)>LIMIT){send({ok:false,code:'host_request_invalid'});return;}
      const newline=buffer.indexOf('\n');if(newline<0)return;
      if(buffer.slice(newline+1).trim()){send({ok:false,code:'host_request_invalid'});return;}
      try{const reply=handleHostBinding(binding,JSON.parse(buffer.slice(0,newline)));
        send(settings?{...reply,hostSettings:settings()}:reply);}
      catch{send({ok:false,code:'host_request_invalid'});}
    });
  });
  try {
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(endpoint.socketPath,()=>{server.off('error',reject);resolve();});});
    secureOwnerSocket(endpoint.socketPath);
  } catch(error){for(const socket of sockets)socket.destroy();if(server.listening)await new Promise(resolve=>server.close(resolve));
    if(endpoint.directory)try{rmdirSync(endpoint.directory);}catch{}throw error;}
  return {socketPath:endpoint.socketPath,async close(){if(closed)return;closed=true;
    for(const socket of sockets)socket.destroy();await new Promise(resolve=>server.close(resolve));
    try{removeOwnerSocket(endpoint.socketPath);}catch{}if(endpoint.directory)try{rmdirSync(endpoint.directory);}catch{}
  }};
}
export function requestHostBinding({socketPath,request,timeoutMs=5000}) {
  if(!isBrokerRelaySocketPath(socketPath))return Promise.reject(Error('host_endpoint_invalid'));
  return new Promise((resolve,reject)=>{
    const socket=createConnection(socketPath);let buffer='',done=false;
    const end=(error,value)=>{if(done)return;done=true;socket.destroy();error?reject(error):resolve(value);};
    socket.setEncoding('utf8');socket.setTimeout(timeoutMs,()=>end(Error('host_timeout')));
    socket.on('error',()=>end(Error('host_unavailable')));socket.once('close',()=>end(Error('host_closed')));
    socket.once('connect',()=>socket.write(`${JSON.stringify(request)}\n`));
    socket.on('data',chunk=>{buffer+=chunk;if(Buffer.byteLength(buffer)>LIMIT)return end(Error('host_reply_invalid'));
      const n=buffer.indexOf('\n');if(n>=0)try{end(null,JSON.parse(buffer.slice(0,n)));}catch{end(Error('host_reply_invalid'));}});
  });
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  // Explicit socket path; JSON on stdin keeps task text out of shell arguments.
  try{let input='';for await(const chunk of process.stdin){input+=chunk;if(Buffer.byteLength(input)>LIMIT)throw Error('host_request_invalid');}
    const result=await requestHostBinding({socketPath:process.argv[2],request:JSON.parse(input)});
    process.stdout.write(`${JSON.stringify(result)}\n`);if(!result.ok)process.exitCode=1;
  }catch{process.stderr.write('host binding request failed\n');process.exitCode=1;}
}
