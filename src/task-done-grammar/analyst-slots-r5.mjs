import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
// Local typed constituents only. No fixture, task ID, site dictionary or IO.
import {readEntityR3Name,readEntityR6AttributeConstituents} from './entity-slots-r3.mjs';
import {normalizeTDG as norm,normalizedView} from './normalization-r6.mjs';
export function readAnalystR5Slot(type,s,context,G){assertNormalized(s);
 if(type!=='sourcePageR5')return null;
 let body=s.trim(),publicListing=false,officialAuthority=false,owner={kind:'bound_site'};
 const kinds=G.analyst_r5?.source_page_kinds??{};
 // The longest closed kind owns the whole phrase. Named publisher identities
 // are retained as a witness requirement, never inferred from host similarity.
 for(const [surface,kind] of Object.entries(kinds).sort((a,b)=>b[0].length-a[0].length)){
  const n=norm(body);if(n!==surface&&!n.endsWith(' '+surface))continue;
  // Slice the original source through the normalized map: a ligature or
  // astral compatibility letter is not necessarily one raw UTF-16 unit.
  const view=normalizedView(body),cut=view.rawSpan(n.length-surface.length,n.length)[0];
  let prefix=body.slice(0,cut).trim();
  const stripSuffix = re => {
   const v=normalizedView(prefix),m=re.exec(v.text);if(!m)return false;
   prefix=prefix.slice(0,v.rawSpan(m.index,m.index+m[0].length)[0]).trim();return true;
  };
  // Closed modifier sequence: each occurrence contributes its own witness.
  // A qualifier inside a named possessive owner stays part of that identity.
  const seen=new Set();let changed=true;
  while(changed){changed=false;
   for(const [key,re] of [['public',/(?:^| )(?:public|publicly listed)$/u],['official',/(?:^| )official$/u],['own',/(?:^| )own$/u]]){
    if(!stripSuffix(re))continue;if(seen.has(key))return null;seen.add(key);changed=true;
    if(key==='public')publicListing=true;if(key==='official')officialAuthority=true;break;
   }
  }
  const p=norm(prefix);
  if(['her','his'].includes(p))owner={kind:'selected_entity'};
  else if(['','the','its','the site\'s','the website\'s'].includes(p))owner={kind:'bound_site'};
  else {
   const generic=/^(?:the )?(university|museum|library|venue|orchestra|club|league|organization|restaurant|zoo|government|gallery|school|hospital|airport|institution)'s$/u.exec(p);
   if(generic)owner={kind:'bound_site',entityType:generic[1]};
   else {const v=normalizedView(prefix),m=/^(.+?)'s$/u.exec(v.text);if(!m)return null;let rawName=prefix.slice(...v.rawSpan(0,m[1].length));if(rawName.startsWith('the '))rawName=rawName.slice(4);const name=readEntityR3Name(rawName);if(!name)return null;owner={kind:'named_publisher',name};}
  }
  return {kind,owner,publicListing,...(officialAuthority?{officialAuthority:true}:{})};
 }
 return null;
}
export function unsupportedAnalystClaim(claim,text){assertNormalized(text);
 const s=text.slice(claim.a,claim.b),view=normalizedView(s),n=view.text;
 // Quoted QUERY interiors and exact proper names are data. Modifiers consumed
 // by old broad frames are still checked; they cannot bypass the new slots.
 for(const m of n.matchAll(/\b(official|usual|main)\b/gu)){
  const [a,b]=view.rawSpan(m.index,m.index+m[0].length),at=claim.a+a,end=claim.a+b,key=m[1];
  const owner=claim.slotSpans?.find(x=>x.a<=at&&x.b>=end);
  if(owner?.slot==='query')continue;
  const proper=owner&&['calendarKindR8','entityReferenceR8','entityQualifierR8','entityName','entityStreet','location','organization','siteMention','methodBrand','searchPublisherR6'].includes(owner.slot);
  // Named source owners are opaque identity too; qualifiers after the
  // possessive remain outside that identity and still reject.
  const sourceName=claim.sourcePageOwnerName;
  const sourceProper=owner?.slot==='sourcePage'&&sourceName&&s.includes(sourceName)&&a>=s.indexOf(sourceName)&&b<=s.indexOf(sourceName)+sourceName.length;
  const titleDefault=key==='official'&&owner?.slot==='attributes'&&claim.attributeRoles?.length===1&&claim.attributeRoles[0]==='person_title';
  const sourceAuthority=key==='official'&&owner?.slot==='sourcePage'&&claim.sourcePageOfficialAuthority===true;
  const officialSearch=key==='official'&&claim.officialSearchR7===true;
  // The marker must belong to this exact attribute member. A neighboring
  // supported qualifier cannot license an unsupported word elsewhere.
  let attributeQualifier=false;
  if(owner?.slot==='attributes'){
   const raw=text.slice(owner.a,owner.b),parts=readEntityR6AttributeConstituents(raw);
   const part=parts?.find(x=>owner.a+x.a<=at&&owner.a+x.b>=end);
   const attribute=part?.attribute;
   attributeQualifier=key==='official'&&attribute?.role==='address'&&attribute?.officialAuthority===true||key==='main'&&attribute?.role==='address'&&attribute?.addressSelection==='main'||key==='main'&&attribute?.selectionBasis==='main'||key==='usual'&&attribute?.role==='hours'&&attribute?.scheduleBasis==='usual'&&!!attribute.day;
  }
  if(!proper&&!sourceProper&&!titleDefault&&!sourceAuthority&&!officialSearch&&!attributeQualifier)return true;
 }
 // The existing draft address default is the whole published address, not
 // postal deliverability/completeness beyond the page. Explicit postcode has
 // a separate required component flag; other full/complete roles lack defaults.
 // Scope whole-value modifiers to their attribute list item, never to a
 // neighboring phone just because an earlier address requested full output.
 for(const attrSpan of claim.slotSpans?.filter(x=>x.slot==='attributes')??[]){
  const raw=text.slice(attrSpan.a,attrSpan.b),chunks=readEntityR6AttributeConstituents(raw);
  if(chunks){if(chunks.some(x=>/\b(?:full|complete)\b/u.test(norm(x.raw))&&['hours','phone','organizational_email'].includes(x.attribute.role)))return true;}
  else if(norm(raw).split(/,?\s+and\s+|,\s*(?:and\s+)?|\s+along with\s+/u).some(part=>/\b(?:full|complete)\b/u.test(part)&&/\b(?:hours|phone|telephone|email)\b/u.test(part)))return true;
 }
 return false;
}
