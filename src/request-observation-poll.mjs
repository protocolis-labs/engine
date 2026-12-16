import { REQUEST_READ_INTERVAL_MS } from './pure/request-contract.mjs';
export async function pollRequestObservation({waitMs,writeAccepted,read,isFatal=()=>false,now=()=>performance.now(),sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms))}) {
  let afterRead=null,reads=0; const started=now();
  for (;;) {
    if (waitMs!==null && now()-started>=waitMs) break;
    reads+=1;
    let completedRead;
    try { completedRead=await read(); } catch (error) {
      if (isFatal(error)) throw error;
      afterRead=null; break;
    }
    // A late completion cannot erase the last observation made inside the window.
    if (waitMs!==null && now()-started>=waitMs) break;
    afterRead=completedRead;
    if (waitMs===null) break;
    const left=waitMs-(now()-started);
    if (afterRead?.predicateObservation?.sourceDeclaredPredicateSatisfied===true||!writeAccepted||left<=0) break;
    await sleep(Math.min(REQUEST_READ_INTERVAL_MS,left));
  }
  return {afterRead,reads,waitedMs:Math.floor(now()-started)};
}
