import {assertNormalized,opaqueNameCandidate,withSemanticText} from './normalization-r6.mjs';
// Offline noun-phrase readers. Only the adjacent typed lexicon is loaded.
// No task/corpus lookup, site names, clocks, provider access or wildcard residue.
import fs from 'node:fs';
const data=JSON.parse(fs.readFileSync(new URL('./entity-constituents-r3.json',import.meta.url),'utf8'));
const L=data.lexicons;
import {normalizeTDG as norm,normalizedView} from './normalization-r6.mjs';
const connectors=new Set(L.name_connectors),units=new Set(L.name_units),blocked=new Set(L.never_entity_words),days=new Set(L.weekdays),purposes=new Set(L.contact_purpose_words);
const mainPurposesR8=new Set([...L.main_contact_purposes_r7,'main','main public','main visitor','main general information','main visitor information','main contact','main switchboard','main restaurant','main hospital','main office']);
purposes.add('inquiry');purposes.add('hospital');purposes.add('organizational');
const modifiers=new Set(L.attribute_modifiers),titleModifiers=new Set(L.title_modifiers),offices=new Set(L.office_qualifiers);
const includesHead=(s,list)=>(assertNormalized(s,'includesHead'),list.some(head=>s===head||s.endsWith(' '+head)));
for(const x of [...L.weekdays,'january','february','march','april','may','june','july','august','september','october','november','december','zero','one','two','three','four','five','six','seven','eight','nine','ten','eleven','twelve','thirteen','fourteen','fifteen','twenty','hundred','thousand','million'])blocked.add(x);
function entityName(s){assertNormalized(s);return withSemanticText(s,()=>entityNameImpl(s));}
function entityNameImpl(s){assertNormalized(s);if(/^(?:me|you|us|them|him|her|my|your|our|their|its)(?: |$)/u.test(s))return null;
 if(typeof s!=='string'||!s||s!==s.trim()||/^(?:a|an)\b/u.test(s))return null;
 if(L.office_qualifiers.some(q=>[' of ',' for ',' at '].some(relation=>norm(s).startsWith(q+relation))))return null;
 if(!/^[\p{L}\p{M}\s.&+'’\-]+$/u.test(s)||/['’]s?$/u.test(s)||/\b(?:https?|www)\b/iu.test(s))return null;
 const words=s.split(/\s+/u);let proper=false;
 for(let i=0;i<words.length;i++){
  const word=words[i];if(word==='&'||word==='+')continue;
  if(word.includes('.')&&!( /^\p{L}\.$/u.test(word)&&opaqueNameCandidate(word)))return null;
  const n=norm(word).replace(/['’]s$/u,'').replace(/[.]+$/u,'');
  // Reserved selectors never become names through source capitalization.
  if(['main','official','usual'].includes(n)&&!opaqueNameCandidate(word))return null;
  if(connectors.has(n)){if(i===0){if(n!=='the')return null;proper=true;}if(i===words.length-1)return null;continue;}
  if(blocked.has(n)||n.split(/[-–—]/u).some(part=>blocked.has(part)))return null;
  if(units.has(n)){if(opaqueNameCandidate(word))proper=true;continue;}
  if(opaqueNameCandidate(word)||/^(?:d|l)['’][\p{Lu}\p{Lt}]/u.test(word)){proper=true;continue;}
  return null;
 }
 return proper?s:null;
}
function purpose(s){assertNormalized(s);const n=norm(s).replace(/^its /u,'').replace(/-/gu,' ');return n&&n.split(' ').every(w=>purposes.has(w))?n:null;}
function stripModifiers(s,allowed){assertNormalized(s);let words=s.trim().split(/\s+/u);while(allowed.has(norm(words[0]??'')))words.shift();return words.join(' ');}
function attribute(s){assertNormalized(s);
 // A component requirement belongs only to its explicitly adjacent address.
 // Matching uses the shared normalized view; slicing preserves original names.
 const postal=/(?:,? (?:including|with) (?:(?:the|its) )?(?:postcode|postal code|zip code|eircode))$/u.exec(norm(s));
 if(postal){const [a]=normalizedView(s).rawSpan(postal.index,postal.index+postal[0].length);const base=attribute(s.slice(0,a).trim());return base?.role==='address'?{...base,includePostalCode:true}:null;}
 const addressSpecial=/^(official|main) (street|postal) address$/u.exec(norm(s));
 if(addressSpecial)return{role:'address',...(addressSpecial[2]==='postal'?{basis:'postal'}:{}),...(addressSpecial[1]==='official'?{officialAuthority:true}:{addressSelection:'main'})};
 const clean=stripModifiers(s,modifiers);
 const n=norm(clean);
 let m;
 // A day is typed as the regular schedule; it is never an ignored temporal word.
 m=/^(?:regular )?(monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?: (public))?(?: opening)? (?:hours|opening status(?: and hours)?|opening and closing times)$/u.exec(n);
 const usual=/^usual (monday|tuesday|wednesday|thursday|friday|saturday|sunday)(?: (public|visitor))? (?:opening hours|hours|opening status(?: and hours)?|opening and closing times)$/u.exec(n);
 if(usual)return{role:'hours',day:usual[1],regular:true,includeQualifications:true,includeClosedStatus:true,scheduleBasis:'usual',...(usual[2]?{scope:usual[2]}:{})};
 if(!m)m=/^(?:regular )?(?:opening |business |operating )?hours (?:for|on) (monday|tuesday|wednesday|thursday|friday|saturday|sunday)s?$/u.exec(n);
 if(m)return{role:'hours',day:m[1],regular:true,includeQualifications:true,includeClosedStatus:true,...(m[2]?{scope:'public'}:{})};
 if(L.hours_heads.includes(n))return{role:'hours'};
 const title=norm(stripModifiers(n,titleModifiers));
 if(L.title_heads.includes(title))return{role:'person_title',...(title==='university leadership title'?{scope:'university_leadership'}:title==='leadership title'?{scope:'leadership'}:title==='university title'?{scope:'university'}:title==='organizational title'?{scope:'organizational'}:{})};
 if(L.phone_heads.includes(n))return{role:'phone'};
 m=/^(.+?) (?:phone number|telephone number|phone|telephone|number)$/u.exec(n);
 if(m){const originalPrefix=/^(.+?) (?:phone number|telephone number|phone|telephone|number)$/iu.exec(clean)?.[1];const namedBranch=originalPrefix&&entityName(originalPrefix)&&includesHead(originalPrefix,L.phone_branch_heads);const p=!namedBranch&&purpose(m[1]);if(p)return p==='contact'?{role:'phone'}:{role:'phone',purpose:p,...(p.split(' ').includes('public')?{publicListing:true}:{}),...(mainPurposesR8.has(p)?{selectionBasis:'main'}:{})};}
 m=/^(?:(.+?) )?(?:organizational )?email(?: address)?$/u.exec(n);
 if(m){const p=m[1]&&m[1]!=='organizational'?purpose(m[1]):null;if(m[1]&&!p&&m[1]!=='organizational')return null;return{role:'organizational_email',...(p?{purpose:p,...(p.split(' ').includes('public')?{publicListing:true}:{})}:{})};}
 if(n==='mailing address')return{role:'address',basis:'mailing'};
 if(n==='regular opening and closing times')return{role:'hours',regular:true,includeQualifications:true,includeClosedStatus:true};
 if(L.address_heads.includes(n))return{role:'address',...(n==='postal address'?{basis:'postal'}:{})};
 if(L.address_bases.some(b=>n===b+' street address'))return{role:'address',basis:n.replace(/ street address$/u,'')};
 m=/^(main|head office|headquarters|national headquarters|main campus|visitor center|main visitor center) (postal |street )?address$/u.exec(n);
 // An unmodified headquarters/office suffix stays inside the complete ENTITY.
 // A full/complete attribute boundary explicitly selects that address purpose.
 if(m&&L.address_purposes.includes(m[1])&&(m[1]==='main'||/^(?:full|complete)\b/u.test(norm(s))))return{role:'address',purpose:m[1],...(m[2]?.trim()==='postal'?{basis:'postal'}:{})};
 // A named branch, locality, or street remains in the output contract.
 m=/^(.+?) (?:location )?(street address|address)$/u.exec(clean);
 if(m){let q=m[1],main=false;if(q.startsWith('main ')){q=q.slice(5);main=true;}q=q.replace(/ location$/u,'');if(/['’]/u.test(q)||!entityName(q))return null;
  if(/\bstreet$/u.test(q))return{role:'address',street:q,...(main?{purpose:'main'}:{})};
  // Branch/library/office names belong to the complete ENTITY, not an
  // attribute qualifier that can reorder or strip an internal possessive.
  // An unmarked proper-name suffix is not a locality slot. In particular,
  // Cross in Dishoom King's Cross must remain inside the ordered ENTITY.
  // Locality requires an explicit relation in the grammar.

 }
 // Named phone branches likewise remain in ENTITY; unsupported placement
 // is left in residue, never silently flattened into a contact purpose.
 return null;
}
// Parse complete typed list members before trying a separator. This prevents
// the conjunction inside 'opening and closing times' from becoming list syntax.
// The list has no free-text residue and no duplicate roles.
function attributeConstituents(s){assertNormalized(s);
 const whole=attribute(s);if(whole)return[{a:0,b:s.length,raw:s,attribute:whole}];
 const n=norm(s);
 const separators=[...n.matchAll(/,?\s+and\s+|,\s*(?:and\s+)?|\s+along with\s+/gu)];
 if(!separators.length)return null;
 const view=normalizedView(s);
 for(const sep of separators){
  const [a,b]=view.rawSpan(sep.index,sep.index+sep[0].length);
  const left=s.slice(0,a).trimEnd();let right=s.slice(b),rightOffset=b;
  // Anaphoric determiners are permitted only after an explicit list join.
  const anaphor=/^(?:its|the)\s+/u.exec(norm(right));
  if(anaphor){const [,skip]=normalizedView(right).rawSpan(0,anaphor[0].length);right=right.slice(skip);rightOffset+=skip;}
  const l=attribute(left),r=attributeConstituents(right);
  if(!l||!r||r.some(x=>x.attribute.role===l.role))continue;
  const coordinated=r.map((x,i)=>{
   const bare=!anaphor&&i===0&&['phone','telephone','phone number','telephone number','email','email address'].includes(norm(x.raw));
   const shared=bare&&l.purpose&&['phone','organizational_email'].includes(l.role)&&['phone','organizational_email'].includes(x.attribute.role);
   return {...x,attribute:{...x.attribute,...(shared?{purpose:l.purpose,...(l.selectionBasis?{selectionBasis:l.selectionBasis}:{}),...(l.publicListing?{publicListing:true}:{})}:{})},a:x.a+rightOffset,b:x.b+rightOffset,...(i===0&&anaphor?{scopeBoundary:true}:{})};
  });
  return [{a:0,b:left.length,raw:left,attribute:l},...coordinated];
 }
 return null;
}
function scopedAttributeConstituents(s){assertNormalized(s);
 const n=norm(s),publicPrefix=/^(?:publicly listed|public)\s+(.+)$/u.exec(n);
 if(!publicPrefix)return attributeConstituents(s);
 const start=n.length-publicPrefix[1].length,[a]=normalizedView(s).rawSpan(start,n.length);
 const parts=attributeConstituents(s.slice(a));if(!parts)return null;
 // A shared initial qualifier distributes over bare coordinated heads. An
 // independently modified or determined conjunct starts a new scope. The
 // raw qualifier span stays attached to each member that it actually scopes.
 let publicScope=true;
 const qualifierEnd=s.slice(0,a).trimEnd().length;
 return parts.map((x,i)=>{
  if(i>0&&(x.scopeBoundary||/^(?:full|complete|regular|current|official)\b/u.test(norm(x.raw))))publicScope=false;
  const left=i===0?0:x.a+a,right=x.b+a;
  return {...x,a:left,b:right,raw:s.slice(left,right),attribute:{...x.attribute,...(publicScope?{publicListing:true}:{})},...(publicScope?{qualifierSpans:[{kind:'public_listing',a:0,b:qualifierEnd,raw:s.slice(0,qualifierEnd)}]}:{})};
 });
}
function attributes(s){assertNormalized(s);return scopedAttributeConstituents(s)?.map(x=>x.attribute)??null;}
// Offline semantic guard support: source-relative bounds are not contract data.
export function readEntityR6AttributeConstituents(s){assertNormalized(s);return scopedAttributeConstituents(s);}
export function readEntityR3Slot(type,s,context={}){assertNormalized(s);
 switch(type){
  case 'entityR3':case 'entityPlaceR3':return entityName(s);
  case 'entityQuestionNameR3':{const m=/['’]s (.+)$/u.exec(s);return m&&purpose(m[1])?null:entityName(s);}
  case 'entityUnpossessedR3':{const words=s.split(/\s+/u),last=words.at(-1);
   // A two-part X's Y compound without a relational boundary can name a
   // branch or a locality. Leave it open rather than inventing either.
   if(words.length===2&&/['’]s$/u.test(words[0]))return null;
   if(/['’](?:s)?\s/u.test(s)&&/\bstreet$/u.test(s))return null;
   if(/['’](?:s)? main [\p{Lu}\p{Lt}]/u.test(s)&&!includesHead(s,L.address_branch_heads))return null;
   const addressIdentity=L.identity_address_qualifiers.some(q=>norm(s).endsWith(' '+q));
   return (!addressIdentity&&!opaqueNameCandidate(last??'')&&(purposes.has(norm(last))||['headquarters','national'].includes(norm(last))))?null:entityName(s);}
  case 'entityOfficeNameR4':return offices.has(norm(s))?s:null;
  case 'entityDeterminerR4':return s==='the'?true:null;
  case 'entityStateOutputR7':return s==='state'?true:null;
  case 'entityDayHoursR4':{const day=norm(s).replace(/s$/u,'');return days.has(day)?[{role:'hours',day,regular:true,includeQualifications:true,includeClosedStatus:true}]:null;}
  case 'entityAttributesR3':return attributes(s);
  case 'entityUnpossessedAttributesR3':{const a=attributes(s);return a&&a.every(x=>!x.branch&&!x.locality&&!x.street)?a:null;}
  case 'entityPlainAttributesR3':{const a=attributes(s);return a&&a.every(x=>Object.keys(x).length===1)?a:null;}
  case 'entityPurposeR3':return purpose(s);
  default:return null;
 }
}
export {entityName as readEntityR3Name,attribute as readEntityR3Attribute};
