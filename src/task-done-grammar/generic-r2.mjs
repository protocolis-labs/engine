import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
import {parse as parseDomain} from './tldts-r2.cjs';
export {parseDomain};
import {normalizeTDG as norm,normalizedView} from './normalization-r6.mjs';
const iso=(y,m,d)=>`${String(y).padStart(4,'0')}-${String(m).padStart(2,'0')}-${String(d).padStart(2,'0')}`;
const valid=s=>(assertNormalized(s,'valid'),/^\d{4}-\d{2}-\d{2}$/u.test(s)&&Number.isFinite(+new Date(s+'T00:00:00Z'))&&new Date(s+'T00:00:00Z').toISOString().slice(0,10)===s);
const plus=(s,n)=>{const d=new Date(s+'T00:00:00Z');d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10);};
function date(s,G){assertNormalized(s);s=norm(s);if(valid(s))return {y:+s.slice(0,4),m:+s.slice(5,7),d:+s.slice(8,10)};let a=/^(\d{1,2}) ([a-z]+)(?:,? (\d{4}))?$/u.exec(s),b=/^([a-z]+) (\d{1,2})(?:,? (\d{4}))?$/u.exec(s);if(a&&G.months[a[2]])return{y:a[3]?+a[3]:null,m:G.months[a[2]],d:+a[1]};if(b&&G.months[b[1]])return{y:b[3]?+b[3]:null,m:G.months[b[1]],d:+b[2]};const dy=/^(\d{1,2}),? (\d{4})$/u.exec(s);if(dy)return{y:+dy[2],m:null,d:+dy[1]};if(/^\d{1,2}$/u.test(s))return{y:null,m:null,d:+s};return null;}
function resolved(d,anchor,inherited={}){const y=d.y??inherited.y;const m=d.m??inherited.m;if(!m)return null;if(y){const x=iso(y,m,d.d);return valid(x)?x:null;}for(let yy=+anchor.date.slice(0,4);yy<=+anchor.date.slice(0,4)+400;yy++){const x=iso(yy,m,d.d);if(valid(x)&&x>=anchor.date)return x;}return null;}
function interval(s,anchor,G){assertNormalized(s);let n=norm(s).replace(/,? inclusive$/u,'');let m=/^(?:between (.+) and (.+)|from (.+) (?:to|through) (.+)|(.+?)\s*[–—]\s*(.+)|(.+?) through (.+)|(.+?) or (.+))$/u.exec(n);if(!m)return null;const ss=m.slice(1).filter(x=>x!==undefined);if(ss.length!==2)return null;const a=date(ss[0],G),b=date(ss[1],G);if(!a||!b)return null;let from=resolved(a,anchor,{y:b.y,m:b.m}),to=from&&resolved(b,anchor,{y:a.y??+from.slice(0,4),m:a.m??+from.slice(5,7)});if(!from||!to||to<from)return null;return n.includes(' or ')?{kind:'local_date_set',dates:[from,to]}:{kind:'local_date_interval',from,to,includeFrom:true,includeTo:true};}
function eventWindow(s,anchor,G){assertNormalized(s);if(!anchor)return null;const n=norm(s);let reading,id;if(n==='this weekend'){const dow=new Date(anchor.date+'T00:00:00Z').getUTCDay();const sat=plus(anchor.date,dow===0?-1:6-dow);reading={kind:'local_date_interval',from:sat,to:plus(sat,1),includeFrom:true,includeTo:true};id='DATE-THIS-WEEKEND';}else if(n==='upcoming'){reading={kind:'local_date_lower_bound',from:anchor.date,includeFrom:true};id='DATE-UPCOMING-RESOLVED';}else {reading=interval(s,anchor,G);id='DATE-EXPLICIT-RANGE';if(!reading){const d=date(s,G);const x=d&&resolved(d,anchor);if(x){reading={kind:'local_date_interval',from:x,to:x,includeFrom:true,includeTo:true};id='DATE-EXPLICIT-DAY';}}}return reading?{role:'event',readingId:id,readings:[reading],selectionInvariantRequired:false,requiresFilterRoute:false}:null;}
function zoneMention(s,context,G){assertNormalized(s);const n=norm(s),z=context.anchor?.zone;if(!z)return null;const simple=z.split('/').at(-1).replace(/_/gu,' ');if(n===norm(z)||n===norm(simple)||n===norm(simple)+' time')return z;const aliases=G.zone_aliases_v2;if((aliases[z]??[]).some(a=>n===a||n===a+' time'))return z;return null;}
export function readGenericSlot(type,s,context,G){assertNormalized(s);const n=norm(s);switch(type){
 case 'anchorDateV2':{const d=date(s,G);const v=d?.y&&d.m&&iso(d.y,d.m,d.d);return v===context.anchor?.date?v:null;}
 case 'anchorWeekdayV2':{const day=['sunday','monday','tuesday','wednesday','thursday','friday','saturday'][new Date(context.anchor?.date+'T00:00:00Z').getUTCDay()];return n===day?day:null;}
 case 'zoneV2':return zoneMention(s,context,G);
 case 'eventWindowV2':return eventWindow(s,context.anchor,G);
 case 'nextSelectionV2':{const m=/^next (\w+|\d+)$/u.exec(n);const N=m&&(G.numbers[m[1]]??+m[1]);return N>=1&&N<=12?{kind:'FIRST',N}:null;}
 case 'calendarSelectionV2':{if(['all','every','each'].includes(n))return{kind:'ALL'};const m=/^(?:(first|any|at least|exactly) )?(\w+|\d+)$/u.exec(n);const N=m&&(G.numbers[m[2]]??+m[2]);return N>=1&&N<=12?{kind:m[1]==='first'?'FIRST':m[1]==='at least'?'ATLEAST':'ANY',N}:null;}
 case 'quantityV2':{const N=G.numbers[n]??+n;return Number.isInteger(N)&&N>=1&&N<=12?N:null;}
 case 'eventTypeV2':return G.event_types_v2[n]??null;
 case 'searchTypeV2':return G.search_types_v2[n]??null;
 case 'searchAttributesV2':{const parts=n.split(/,?\s+and\s+|,\s*(?:and\s+)?/u);const roles=parts.map(x=>G.output_attributes_v2[x]);return roles.every(Boolean)?[...new Set(roles)].map(role=>typeof role==='string'?{role}:structuredClone(role)):null;}
 default:return null;
}}
