import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
import {normalizeTDG as norm} from './normalization-r6.mjs';
import {typeNoun} from './type-noun-r14.mjs';
import {readCalendarR8Slot} from './calendar-slots-r8.mjs';
import {readCalendarR3Slot} from './calendar-slots-r3.mjs';
// A span the closed calendar readers already own is never a seeded search kind:
// the seed must not steal a closed kind's span from its owning production.
const calendarKind=(s,context,G)=>!!(readCalendarR8Slot('calendarKindR8',s,context,G)
 ??readCalendarR8Slot('calendarNamedKindR9',s,context,G)??readCalendarR3Slot('eventKindR3',s,context,G));
// The seeded noun matches a span when both canonical singulars are equal (the
// reader returns the proposal's own verbatim type, never a rewritten case).
const seededMatch=(noun,context,G,s)=>context?.typeNoun&&noun.singular!==null
 &&noun.singular===typeNoun({op:'canonical',noun:context.typeNoun}).singular&&!calendarKind(s,context,G)?context.typeNoun:null;
import {readEntityR3Name} from './entity-slots-r3.mjs';
import {parseDomain} from './generic-r2.mjs';
export function readConstituentSlot(type,s,context,G){assertNormalized(s);
 const n=norm(s);
 if(type==='namedSearchOwnerR6'){
  const raw=s.replace(/^the\s+/u,'');
  const name=readEntityR3Name(raw);if(!name)return null;
  const heads=[...G.constituentLexicons.instrument_intros,...G.constituentLexicons.search,...G.constituentLexicons.output,...G.constituentLexicons.politeness];
  if(heads.some(x=>norm(raw)===norm(x)||norm(raw).startsWith(norm(x)+' ')))return null;
  // Avoid inventing a second semantic reading for an already supported exact
  // lexical brand. Other proper names carry a publisher witness, not an alias.
  try{const site=context.site??context.website;const host=new URL((typeof site==='object'?site.hostname:site).includes('://')?(typeof site==='object'?site.hostname:site):'https://'+(typeof site==='object'?site.hostname:site)).hostname;
   const stem=parseDomain(host,{allowPrivateDomains:true}).domain?.split('.')[0];
   if(stem&&norm(name).replace(/[^\p{L}\p{N}]/gu,'')===stem.replace(/[^\p{L}\p{N}]/gu,''))return null;
  }catch{return null;}
  return name;
 }

 if(type==='selectionR3'){
  if(n==='first')return {kind:'FIRST',N:1};
  if(['all','each','every'].includes(n))return {kind:'ALL'};
  const m=/^(?:(first|top|initial|leading|at least|any|exactly) )?(\d+|\p{L}+)$/u.exec(n);
  const N=m&&(G.numbers[m[2]]??+m[2]);
  return Number.isInteger(N)&&N>=1&&N<=12?{kind:['first','top','initial','leading'].includes(m[1])?'FIRST':m[1]==='at least'?'ATLEAST':'ANY',N}:null;
 }
  if(type==='legacyTypeR3'){for(const [key,forms]of Object.entries(G.member_types))if(forms.includes(n))return key==='clinic'?'health clinic':forms[0];const noun=typeNoun({op:'canonical',noun:s});if(noun.generic)return null;{const seeded=seededMatch(noun,context,G,s);if(seeded)return seeded;}for(const prefix of G.constituentLexicons.legacy_kind_qualifiers_r4??[])for(const head of G.constituentLexicons.legacy_kind_heads_r4??[])if(n===norm(prefix+' '+head))return s.slice(0,prefix.length)+' campus event';return null;}
  if(type==='genericReferenceR3')return typeNoun({op:'canonical',noun:s}).generic||null;
  if(type==='kindR3'){
   const noun=typeNoun({op:'canonical',noun:s});
   if(noun.generic)return null;
   const aliases=G.constituentLexicons.search_kind_aliases;
   if(Object.hasOwn(aliases,n))return aliases[n];
   if(Object.hasOwn(G.search_types_v2,n))return G.search_types_v2[n];
   return seededMatch(noun,context,G,s);
  }
 if(type==='attributesR3'){
  const dict={...G.output_attributes_v2,...G.constituentLexicons.output_attribute_aliases};
  const parts=n.split(/,?\s+and\s+|,\s*(?:and\s+)?|\s*\+\s*|\s+along with (?:their )?/u).map(x=>x.replace(/^(?:their|the|each|its) /u,''));
  const a=parts.map(x=>{let key=x;const m=/^(full|complete) (.+)$/u.exec(key);if(m){key=m[2];const v=dict[key];if(v!=='title'&&v?.role!=='title')return null;}return Object.hasOwn(dict,key)?dict[key]:null;});
  return a.every(Boolean)?[...new Set(a)].map(v=>typeof v==='string'?{role:v}:structuredClone(v)):null;
 }
 return null;
}
