import {assertNormalized,opaqueNameCandidate,withSemanticText} from './normalization-r6.mjs';
// Pure constituent readers. No corpus, site dictionary, task IDs, file IO or provider access.
import {normalizeTDG as norm,normalizedView} from './normalization-r6.mjs';
const blocked=new Set(('free currently now admission walking distance and or then if unless that which with without from for by to at in on as using according email send call buy purchase book reserve delete cancel compare recommend suggest exclude excluding except only not no never before after today tomorrow yesterday published released added upcoming newest latest best cheapest first next last all every any top bottom report find check locate look tell give show list what where does is are have hold should must can could would will please monday tuesday wednesday thursday friday saturday sunday').split(' '));
const connectors=new Set(['of','the','de','van','von','del','la','du','des','da','di']);
const units=new Set(['museum','museums','restaurant','head','office','headquarters','press','box','visitor','center','centre','library','department','admissions','registrar','main','international']);
function entityName(s){assertNormalized(s);return withSemanticText(s,()=>entityNameImpl(s));}
function entityNameImpl(s){assertNormalized(s);if(/^(?:me|you|us|them|him|her|my|your|our|their|its)(?: |$)/u.test(s))return null;
  if(typeof s!=='string'||!s.trim()||s!==s.trim()||/^(?:the|a|an)\b/iu.test(s))return null;
  if(!/^[\p{L}\p{M}\s.&+'’\-]+$/u.test(s)||/['’]s?$/u.test(s)||/[.](?!\s|$)/u.test(s)||/\b(?:https?|www)\b/iu.test(s))return null;
  const words=s.split(/\s+/u);if(words.some(w=>w.includes('.')&&!(/^\p{L}\.$/u.test(w)&&opaqueNameCandidate(w))))return null;let proper=false;
  for(const word of words){
    if(word==='&'||word==='+')continue;
    const n=norm(word).replace(/['’]s$/u,'').replace(/[.]+$/u,'');
    if(['main','official','usual'].includes(n)&&!opaqueNameCandidate(word))return null;
    if(blocked.has(n))return null;
    if(connectors.has(n))continue;
    if(units.has(n))continue;
    if(opaqueNameCandidate(word)||/^(?:d|l)['’][\p{Lu}\p{Lt}]/u.test(word)){proper=true;continue;}
    return null;
  }
  return proper?s:null;
}
const weekdays=new Set(['monday','tuesday','wednesday','thursday','friday','saturday','sunday']);
const purposeWords=new Set(['main','public','general','enquiries','inquiries','information','contact','switchboard','customer','services','supporter','care','press','office','international','museum','restaurant','box','visitor','entrance']);
function purpose(s){assertNormalized(s);const n=norm(s).replace(/^its /u,'');return n&&n.split(' ').every(w=>purposeWords.has(w))?n:null;}
function attribute(s){assertNormalized(s);
 const n=norm(s);
 if(['phone number','telephone number','contact phone number'].includes(n))return{role:'phone'};
 let m=/^(?:(regular) )?(monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?: opening)? hours$/u.exec(n);
 if(m)return{role:'hours',day:m[2],regular:true,includeQualifications:true,includeClosedStatus:true};
 if(/^(?:opening|business|operating)? ?hours$/u.test(n))return{role:'hours'};
 if(/^(?:university )?leadership title$/u.test(n))return{role:'person_title',scope:n.startsWith('university ')?'university_leadership':'leadership'};
 if(n==='title')return{role:'person_title'};
 m=/^(?:(.+?) )?(?:phone number|telephone number|number)$/u.exec(n);
 if(m){if(!m[1])return n==='number'?null:{role:'phone'};const p=purpose(m[1]);if(p)return p==='contact'?{role:'phone'}:{role:'phone',purpose:p};return null;}
 m=/^(?:(.+) )?(?:organizational )?email(?: address)?$/u.exec(n);
 if(m){const p=m[1]&&m[1]!=='organizational'?purpose(m[1]):null;if(m[1]&&!p&&m[1]!=='organizational')return null;return{role:'organizational_email',...(p?{purpose:p}:{})};}
 if(['address','street address','postal address'].includes(n))return{role:'address'};
 if(['visitor street address','visitor entrance street address','postal street address'].includes(n))return{role:'address',basis:n.replace(/ street address$/u,'')};
 m=/^(.+?) (street address|address)$/u.exec(s);
 if(m){let q=m[1],main=false;if(q.startsWith('main ')){q=q.slice(5);main=true;}if(!entityName(q))return null;
  if(/\bstreet$/u.test(q))return{role:'address',street:q,...(main?{purpose:'main'}:{})};
  if(/\b(?:library|building|campus|museum|center|centre|office)$/u.test(q))return{role:'address',branch:q,...(main?{purpose:'main'}:{})};
  if(!main&&m[2]==='street address')return{role:'address',locality:q};
 }
 return null;
}
function attributes(s){assertNormalized(s);
 // Each phrase is a complete typed attribute; unsupported modifiers reject.
 const parts=s.split(/,?\s+and\s+|,\s*(?:and\s+)?|\s+along with (?:their )?/iu);
 const out=parts.map(attribute);return out.length&&out.every(Boolean)?out:null;
}
export function readEntitySlot(type,s,context={}){assertNormalized(s);
 switch(type){
  case 'entityV2':case 'entityPlaceV2':return entityName(s);
  case 'entityUnpossessedV2':return /['’](?:s\b|\s)/u.test(s)?null:entityName(s);
  case 'entityPlainAttributesV2':{const a=attributes(s);return a&&a.every(x=>Object.keys(x).length===1)?a:null;}
  case 'entityAttributesV2':return attributes(s);
  case 'entityPurposeV2':return purpose(s);
  default:return null;
 }
}
