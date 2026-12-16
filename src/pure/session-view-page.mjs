// LIVEVIEW1112 (design section 3; rulings 156, 186, 187, 193 to 195): the one page of a session's live view. The engine
// serves it; the standalone window, the desktop app and an integrator's frame all show this same page. It draws the bar,
// the border and the buttons ITSELF, around a picture: the viewed page's pixels never run here (img-src blob: only).
//
// What it shows is told by the server with every frame reply (X-APC-View: the lease's own view model, src/pure/
// view-lease.mjs): the bar's line, the border, which buttons exist. The page decides nothing: a press is sent and the
// next reply says what became of it. Input is sent only while the server says "control", and the server drops it in
// every other state whatever a page sends.
//
// Liveness is the connection (ruling 186): the frame request is held by the server and asked again at once, with no
// page timer in between, so a hidden page (whose timers the browser slows) stays alive as long as it is connected.
export const SESSION_VIEW_REASONS = Object.freeze({
  session_ended: 'The session ended.', page_lost: 'The page was lost.', browser_lost: 'The browser was lost.',
  connection_lost: 'The connection was lost.', stopped: 'The view was stopped.',
});

// (Ruling 194; rows 10 and 22.) `held` is the view's one holder: the key only this page has, sent with every request,
// and the paths it asks at, which name no token. The page forbids its own address as a referrer and drops it from the
// address it shows, so nothing it loads or sends can carry the one-use token.
export const sessionViewPage = (token, features, held = null) => `<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>APC live view</title>
<style>html,body{margin:0;height:100%;background:#20232a;color:#fff;font:14px system-ui;overflow:hidden}
header{display:flex;align-items:center;gap:12px;min-height:40px;padding:0 12px;background:#111;border-bottom:1px solid #444;box-sizing:border-box}
#bar{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}#note{flex:1;color:#bbb;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
#warning{color:#111;background:#fd5;padding:2px 8px;border-radius:3px;font-weight:600}#warning:empty,#note:empty{display:none}#note:empty+#warning{margin-left:auto}
button{font:inherit;padding:6px 14px;border-radius:4px;border:1px solid #888;background:#2b2f38;color:#fff;cursor:pointer}button[hidden]{display:none}
main{height:calc(100% - 41px);display:flex;align-items:flex-start;justify-content:center;padding:6px;box-sizing:border-box}
#wrap{position:relative;display:inline-flex;max-width:100%;max-height:100%;border:3px solid transparent;border-radius:4px;box-sizing:border-box}
#wrap.glow{border-color:#4a90d9;box-shadow:0 0 12px #4a90d9aa}#wrap.pulse{border-color:#fd5;animation:pulse 1s ease-in-out infinite}#wrap.solid{border-color:#3c3}
@keyframes pulse{50%{border-color:#fd53;box-shadow:0 0 14px #fd5}}
img{display:block;max-width:100%;max-height:calc(100vh - 59px);width:auto;height:auto;touch-action:none;user-select:none}
#take{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);font-size:16px;padding:12px 22px;background:#1b62b8;border-color:#fff;box-shadow:0 2px 12px #000a}
#keys{position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0}#closed{padding:24px}</style>
<header><span id="bar" role="status"></span><span id="note"></span><span id="warning" role="alert"></span><button id="stay" hidden>Stay in control</button><button id="give" hidden>Give back control</button></header>
<main><div id="wrap"><img id="view" draggable="false" alt=""><button id="take" hidden>Take control</button></div></main>
<textarea id="keys" autocomplete="off" autocapitalize="off" spellcheck="false"></textarea>
<script>
const F=${JSON.stringify(features)},P=${JSON.stringify(held ? held.paths : { state: `/${token}/state`, frame: `/${token}/frame`, event: `/${token}/event` })},H=${JSON.stringify(held ? { 'X-APC-View-Key': held.key } : {})},img=document.querySelector('#view'),keys=document.querySelector('#keys'),$=id=>document.getElementById(id);
${held ? "try{history.replaceState(null,'','/view');}catch{}" : ''}
let stopped=false,busy=false,queue=[],button=false,state='',shownFrame=0;
const closed=why=>{if(stopped)return;stopped=true;document.title='View closed';document.body.textContent='';const p=document.createElement('p');p.id='closed';p.textContent='View closed.'+(why?' '+why:'');document.body.append(p);};
const draw=v=>{if(!v||stopped)return;if(v.state==='ended'){closed(v.reason||'');return;}state=v.state;$('bar').textContent=v.bar||'';document.title=v.bar||'APC live view';
$('note').textContent=v.note||'';$('warning').textContent=v.warning||'';$('wrap').className=v.border==='none'?'':v.border||'';
$('take').hidden=!v.takeControl;$('give').hidden=!v.giveBack;$('stay').hidden=!v.stay;};
async function flush(){if(busy||stopped||!queue.length)return;busy=true;const events=queue.splice(0,64);
try{const r=await fetch(P.event,{method:'POST',headers:{'Content-Type':'application/json',...H},body:JSON.stringify({events}),referrerPolicy:'no-referrer'});if(r.status===410)closed('');}catch{closed('');}
busy=false;flush();}
const send=e=>{if(stopped)return;if(!e.action)e.frame=shownFrame;const last=queue[queue.length-1];if(e.kind==='move'&&last&&last.kind==='move')queue[queue.length-1]=e;else queue.push(e);flush();};
const input=e=>{if(state==='control')send(e);};
async function frame(){while(!stopped){let wait=0;const began=Date.now();try{const r=await fetch(P.frame,{headers:H,referrerPolicy:'no-referrer'});let v=null;try{v=JSON.parse(decodeURIComponent(r.headers.get('X-APC-View')||'null'));}catch{}
if(r.status===200){const b=await r.blob(),u=URL.createObjectURL(b);await new Promise(res=>{img.onload=res;img.onerror=res;img.src=u;});shownFrame=Number(r.headers.get('X-APC-Frame'))||0;URL.revokeObjectURL(u);draw(v);}
else if(r.status===204){draw(v);if(Date.now()-began<150)wait=200;}else if(r.status===503)wait=200;else{closed('');return;}}catch{closed('');return;}
if(wait)await new Promise(res=>setTimeout(res,wait));}}
frame();
const at=e=>{const b=img.getBoundingClientRect();const fx=(e.clientX-b.left)/b.width,fy=(e.clientY-b.top)/b.height;return b.width>0&&b.height>0&&fx>=0&&fx<1&&fy>=0&&fy<1?{fx,fy}:null;};
img.addEventListener('pointerdown',e=>{const p=at(e);if(!p||state!=='control')return;e.preventDefault();keys.focus();button=true;img.setPointerCapture(e.pointerId);input({kind:'down',...p});});
img.addEventListener('pointerup',e=>{if(!button)return;button=false;const p=at(e);e.preventDefault();input(p?{kind:'up',...p}:{kind:'release'});});
const letGo=()=>{if(!button)return;button=false;input({kind:'release'});};img.addEventListener('pointercancel',letGo);img.addEventListener('lostpointercapture',letGo);window.addEventListener('blur',letGo);
img.addEventListener('pointermove',e=>{if(!button&&!F.hover)return;const p=at(e);if(p)input({kind:'move',...p});});
if(F.wheel)img.addEventListener('wheel',e=>{const p=at(e);if(!p)return;e.preventDefault();input({kind:'wheel',...p,dx:Math.max(-2000,Math.min(2000,e.deltaX)),dy:Math.max(-2000,Math.min(2000,e.deltaY))});},{passive:false});
const NAMED=['Enter','Backspace','Delete','ArrowLeft','ArrowRight','ArrowUp','ArrowDown','Home','End','Escape'];
keys.addEventListener('keydown',e=>{if(e.isComposing||e.key==='Process'||e.ctrlKey||e.metaKey||e.altKey)return;
if(e.key==='Tab'){e.preventDefault();if(F.tab)input({kind:'key',key:'Tab',shift:e.shiftKey});return;}
if(NAMED.includes(e.key)||(F.unicode?[...e.key].length===1:/^[\\x20-\\x7e]$/.test(e.key))){e.preventDefault();input({kind:'key',key:e.key});}});
keys.addEventListener('input',e=>{if(!e.isComposing)keys.value='';});
if(F.text){keys.addEventListener('compositionend',e=>{if(e.data&&[...e.data].length<=256)input({kind:'text',text:e.data});keys.value='';});
keys.addEventListener('paste',e=>{e.preventDefault();const t=(e.clipboardData&&e.clipboardData.getData('text/plain'))||'';if(t&&[...t].length<=256)input({kind:'text',text:t});});}
else keys.addEventListener('paste',e=>e.preventDefault());
$('take').onclick=()=>send({action:'take'});$('give').onclick=()=>send({action:'give'});$('stay').onclick=()=>send({action:'stay'});
</script>`;
