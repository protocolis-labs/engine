import {assertSemanticRecord} from './normalization-r6.mjs';
import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
import {readGenericSlot} from './generic-r2.mjs';
import {normalizeTDG as norm} from './normalization-r6.mjs';
const iso=(y,m,d)=>`${String(y).padStart(4,'0')}-${String(m).padStart(2,'0')}-${String(d).padStart(2,'0')}`;
const valid=s=>(assertNormalized(s,'valid'),/^\d{4}-\d{2}-\d{2}$/u.test(s)&&Number.isFinite(+new Date(s+'T00:00:00Z'))&&new Date(s+'T00:00:00Z').toISOString().slice(0,10)===s);
const add=(s,n)=>{const d=new Date(s+'T00:00:00Z');d.setUTCDate(d.getUTCDate()+n);return d.toISOString().slice(0,10);};
const weekday=['sunday','monday','tuesday','wednesday','thursday','friday','saturday'];
function endMonth(s){assertNormalized(s);const d=new Date(s+'T00:00:00Z');d.setUTCMonth(d.getUTCMonth()+1,0);return d.toISOString().slice(0,10);}
function nextMonth(s){assertNormalized(s);const d=new Date(s+'T00:00:00Z');d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()+1);return d.toISOString().slice(0,10);}
function interval(from,to,id='DATE-RELATIVE-RANGE',predicate){if(!valid(from)||!valid(to)||to<from)return null;return{role:'event',readingId:id,readings:[{kind:'local_date_interval',from,to,includeFrom:true,includeTo:true}],selectionInvariantRequired:false,requiresFilterRoute:false,...(predicate?{predicate}:{})};}
function lower(from,id='DATE-UPCOMING-RESOLVED',predicate){return{role:'event',readingId:id,readings:[{kind:'local_date_lower_bound',from,includeFrom:true}],selectionInvariantRequired:false,requiresFilterRoute:false,...(predicate?{predicate}:{})};}
const quantity=(n,G)=>(assertNormalized(n,'quantity'),G.numbers[n]??({thirteen:13,fourteen:14,fifteen:15,sixteen:16,seventeen:17,eighteen:18,nineteen:19,twenty:20,thirty:30}[n])??(/^\d+$/u.test(n)?+n:null));
function zone(s,context,G){assertNormalized(s);const n=norm(s).replace(/^(?:the )?/u,'').replace(/ (?:time zone|time)$/u,'');const z=context.anchor?.zone;if(!z)return null;const names=[z,z.split('/').at(-1).replace(/_/gu,' '),...(G.zone_aliases_v2?.[z]??[]),...(G.calendar_zone_aliases_r3?.[z]??[])].map(norm);return names.includes(n)?z:null;}
function zoneFrame(s,context,G){assertNormalized(s);let n=norm(s).replace(/^,?\s*(?:and (?:my |the )?time zone is |and use |in |as today in )/u,'').replace(/ as the time zone$/u,'');if(n.startsWith('(')&&n.endsWith(')'))return zone(n.slice(1,-1),context,G);const m=/^(.+?)\s*\((.+)\)$/u.exec(n);if(m)return zone(m[1],context,G)&&zone(m[2],context,G)?context.anchor.zone:null;return zone(n,context,G);}
function anchor(s,context,G){assertNormalized(s);let n=norm(s).replace(/;$/u,'').trim().replace(/^(?:for this (?:request|question),?\s*)/u,'');const p=/^(?:today(?: is| means|:)?|as of|if today is|take today (?:as|to be)|taking today (?:as|to be)|with today (?:being|set to)|since today is|for a reference date of|for today,)\s+(.+)$/u.exec(n);let body;if(p)body=p[1];else{const m=/^(?:use|using)\s+(.+)$/u.exec(n);if(!m)return null;body=m[1];if(!/\bas today\b/u.test(body))return null;body=body.replace(/,?\s+as today(?= in |$)/u,'');}
 body=body.replace(/,$/u,'');let day=null;const w=/^(sunday|monday|tuesday|wednesday|thursday|friday|saturday),?\s+/u.exec(body);if(w){day=readGenericSlot('anchorWeekdayV2',w[1],context,G);if(!day)return null;body=body.slice(w[0].length);}
 for(let i=1;i<=body.length;i++){const ds=body.slice(0,i).trim().replace(/,$/u,'');const date=readGenericSlot('anchorDateV2',ds,context,G);if(!date)continue;let tail=body.slice(i).trim().replace(/^[,;]\s*/u,'').replace(/^,?\s*as today\s*/u,'');if(!tail)return{date,zone:null};const z=zoneFrame(tail,context,G);if(z)return{date,zone:z};}return null;
}
function relativeDate(s,context,G){assertNormalized(s);const n=norm(s),a=context.anchor?.date;if(!valid(a??''))return null;if(n==='today')return a;if(n==='tomorrow')return add(a,1);const w=/^(?:this |coming )?(sunday|monday|tuesday|wednesday|thursday|friday|saturday)$/u.exec(n);if(w){const delta=(weekday.indexOf(w[1])-new Date(a+'T00:00:00Z').getUTCDay()+7)%7;return add(a,delta);}if(['the end of this month','the end of the month'].includes(n))return endMonth(a);const m=/^the end of ([a-z]+)$/u.exec(n);if(m&&G.months[m[1]]){let y=+a.slice(0,4);if(G.months[m[1]]<+a.slice(5,7))y++;return endMonth(iso(y,G.months[m[1]],1));}const parsed=readGenericSlot('eventWindowV2',n,context,G);return parsed?.readings.length===1&&parsed.readings[0].from===parsed.readings[0].to?parsed.readings[0].from:null;}
function duration(s,G){assertNormalized(s);const n=norm(s);if(/^(?:the )?next fortnight$/u.test(n))return 14;const m=/^(?:the )?next (\w+|\d+) (?:calendar )?days$/u.exec(n);const q=m&&quantity(m[1],G);return q>=1&&q<=366?q:null;}
function window(s,context,G){assertNormalized(s);if(!valid(context.anchor?.date??''))return null;const a=context.anchor.date;let n=norm(s),predicate;
 if(/^(?:published|released|added|updated)\b/u.test(n))return null;
 if(n==='starting today'||n==='beginning today')return {...lower(a),predicate:'starts_on'};
 // Temporal verbs preserve their role. Publication/added/updated never enter this event reader.
 n=n.replace(/^(?:for (?:the period )?|over |within |during |in |fall within )/u,'');
 const start=/^(?:(?:that )?(?:start|starts|begin|begins)|starting|beginning)(?: on)?\s+/u.exec(n);
 const running=/^(?:(?:are |is )?(?:listed as )?)?running(?: on)?\s+/u.exec(n);
 if(start){predicate='starts_on';n=n.slice(start[0].length);}
 else if(running){predicate='runs_overlap';n=n.slice(running[0].length);}
 else n=n.replace(/^(?:(?:are |is )?(?:happening|occurring|taking place|scheduled(?: for)?|listed for|dated)|run|happen|are on)\s+/u,'');
 n=n.replace(/'s$/u,'');
 if(/^(?:published|released|added|updated)\b/u.test(n))return null;
 const legacy=G.date_readings?.find(d=>d.values.includes(n)&&['DATE-UPCOMING','DATE-TODAY','DATE-CURRENT-MONTH'].includes(d.id));if(legacy)return{role:'event',readingId:legacy.id,readings:structuredClone(legacy.readings),selectionInvariantRequired:false,requiresFilterRoute:false,...(predicate?{predicate}:{})};
 const pair=/^(this (?:coming )?weekend),\s*(.+)$/u.exec(n);if(pair){const x=window(pair[1],context,G),y=window(pair[2],context,G);if(!x||!y||JSON.stringify(x.readings)!==JSON.stringify(y.readings))return null;return predicate?{...x,predicate}:x;}
 n=n.replace(/,?\s+(?:inclusive|including both days|including those dates|both included)$/u,'');
 if(['this weekend','this coming weekend','the coming saturday and sunday','this coming saturday and sunday'].includes(n)){const d=new Date(a+'T00:00:00Z').getUTCDay(),sat=add(a,d===0?-1:6-d);return interval(sat,add(sat,1),'DATE-THIS-WEEKEND',predicate);}
 if(n==='next month'){const from=nextMonth(a);return interval(from,endMonth(from),'DATE-NEXT-MONTH',predicate);}
 if(/^next week(?:,? monday (?:to|through) sunday)?$/u.test(n)){const dow=new Date(a+'T00:00:00Z').getUTCDay(),mon=add(a,dow===0?1:8-dow);return interval(mon,add(mon,6),'DATE-NEXT-WEEK',predicate);}
 if(n==='today and tomorrow')return interval(a,add(a,1),'DATE-TODAY-TOMORROW',predicate);
 if(['from today onward','today onward','on or after today','upcoming'].includes(n))return lower(a,'DATE-UPCOMING-RESOLVED',predicate);
 if(n==='after today')return lower(add(a,1),'DATE-AFTER-TODAY',predicate);
 if(/^(?:the )?(?:rest|remainder) of this month(?:,? including today)?$/u.test(n))return interval(a,endMonth(a),'DATE-REST-OF-MONTH',predicate);
 if(n==='after today and within this month'||n==='after today but before the end of this month')return interval(add(a,1),endMonth(a),'DATE-AFTER-TODAY-MONTH',predicate);
 const dd=/^((?:the )?next (?:(?:\w+|\d+) (?:calendar )?days|fortnight)),?\s*(?:incl(?:uding)? today|today included|(?:beginning|starting) tomorrow)$/u.exec(n);if(dd){const count=duration(dd[1],G),from=/tomorrow$/u.test(n)?add(a,1):a;return count?interval(from,add(from,count-1),'DATE-NEXT-DAYS',predicate):null;}
 const range=/^(?:between (.+) and (.+)|from (.+) (?:to|through) (.+)|(.+?) through (.+))$/u.exec(n);if(range){const sides=range.slice(1).filter(x=>x!==undefined);if(sides.some(x=>/\b(?:today|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday|end)\b/u.test(x))){const from=relativeDate(sides[0],context,G),to=relativeDate(sides[1],context,G);if(from&&to){const v=interval(from,to,'DATE-RELATIVE-RANGE',predicate);if(v)return v;}}}
 const d=relativeDate(n,context,G);if(d)return interval(d,d,n==='tomorrow'?'DATE-TOMORROW':'DATE-EXPLICIT-DAY',predicate);
 const result=readGenericSlot('eventWindowV2',n,context,G);if(result&&predicate)result.predicate=predicate;return result;
}
// r4: every KIND, KIND qualifier, LOCATION qualifier, and SECTION alias is
// selected from grammar data. Capitalization, host similarity, and a denylist
// never authorize a new value. Preserve the selected qualifier's source spelling
// and possessive order; a site binding never erases a named restriction.
function closedQualifier(s,values){assertNormalized(s);
 const value=s.trim().replace(/^the\s+/iu,'');
 return (values??[]).some(x=>norm(x)===norm(value))?value:null;
}
function qualifiedKind(s,context,G){assertNormalized(s);
 const kinds={...G.event_types_v2,...G.calendar_kinds_r3};
 const n=norm(s);if(Object.hasOwn(kinds,n))return kinds[n];
 for(const [surface,value] of Object.entries(kinds).sort((a,b)=>b[0].length-a[0].length)){
  if(!n.endsWith(' '+surface))continue;
  const words=s.trim().split(/\s+/u),suffixWords=surface.split(/\s+/u).length;
  const name=closedQualifier(words.slice(0,-suffixWords).join(' '),G.calendar_kind_qualifiers_r4);
  if(name)return name+' '+value;
 }
 return null;
}
// Public is a qualifier only in the closed KIND constituent, never in an
// opaque named owner such as a library identity.
export function scopedPublicCalendarKind(s,G){assertNormalized(s);
 const n=norm(s),kinds={...G.event_types_v2,...G.calendar_kinds_r3};
 for(const surface of Object.keys(kinds).filter(k=>norm(k).startsWith('public '))){
  const kind=norm(surface);if(n===kind)return true;
  if(!n.endsWith(' '+kind))continue;
  const words=s.trim().split(/\s+/u),suffixWords=kind.split(/\s+/u).length;
  if(closedQualifier(words.slice(0,-suffixWords).join(' '),G.calendar_kind_qualifiers_r4))return true;
 }
 return false;
}
function location(s,G){assertNormalized(s);
 const m=/^at\s+(?:the\s+)?(.+)$/iu.exec(s.trim());
 return m?closedQualifier(m[1],G.calendar_location_qualifiers_r4):null;
}
function section(s,context,G){assertNormalized(s);
 const original=s.trim().replace(/^the\s+/iu,''),n=norm(original);
 if(Object.hasOwn(G.calendar_sections_r3??{},n))return original;
 for(const surface of Object.keys(G.calendar_sections_r3??{}).sort((a,b)=>b.length-a.length)){
  if(!n.endsWith(' '+surface))continue;
  const words=original.split(/\s+/u),suffixWords=surface.split(/\s+/u).length;
  if(closedQualifier(words.slice(0,-suffixWords).join(' '),G.calendar_section_qualifiers_r4))return original;
 }
 return null;
}
export function readCalendarR3Slot(type,s,context,G){assertNormalized(s);const n=norm(s);switch(type){
 case 'calendarWindowR3':return window(s,context,G);
 case 'calendarAnchorR3':return anchor(s,context,G);
 case 'calendarZoneR3':return /\btime(?: zone)?\b|[/(]/iu.test(s)?zoneFrame(s,context,G):null;
 case 'calendarDurationR3':return duration(n.replace(/^(?:in|over|within|for) /u,''),G);
 case 'calendarWindowStartR3':if(/^(?:incl(?:uding)? today|today included)$/u.test(n))return'today';if(/^(?:beginning|starting) tomorrow$/u.test(n))return'tomorrow';return null;
 case 'nextSelectionR3':{const m=/^next(?: (\w+|\d+))?$/u.exec(n),N=m?(m[1]?quantity(m[1],G):1):null;return N>=1&&N<=12?{kind:'FIRST',N}:null;}
 case 'eventKindR3':return qualifiedKind(s,context,G);
 case 'calendarLocationR3':return location(s,G);
 case 'calendarSectionR3':return section(s,context,G);
 default:return null;
}}
/** Resolve semantic relations only after tiling. No token is consumed here. */
export function resolveCalendarR3(d,context,G){assertSemanticRecord(d);const out=structuredClone(d);if(out.mode!=='calendar')return out;const a=context.anchor?.date;
 if(out.calendarDuration!==undefined){if(out.window)throw Error('duplicate_window');const from=out.calendarWindowStart==='tomorrow'?add(a,1):a;out.window=interval(from,add(from,out.calendarDuration-1),'DATE-NEXT-DAYS');}
 else if(out.calendarWindowStart){if(!out.window||out.window.readingId!=='DATE-REST-OF-MONTH'||out.calendarWindowStart!=='tomorrow')throw Error('unbound_calendar_window_start');out.window.readings[0].from=add(a,1);}
 if(out.calendarInclusiveR3&&(!out.window||out.window.readings.some(r=>r.kind!=='local_date_interval'||r.includeFrom!==true||r.includeTo!==true)))throw Error('unbound_calendar_inclusive');
 if(out.calendarNextR3){if(out.window?.predicate==='runs_overlap')throw Error('ambiguous_next_running_selection');if(!out.window)out.window=lower(a);out.window.predicate='starts_on';out.calendarDatePredicate='starts_on';out.calendarChronologicalR3=true;}
 return out;
}
