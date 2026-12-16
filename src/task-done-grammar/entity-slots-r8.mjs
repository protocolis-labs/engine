import {assertSemanticRecord} from './normalization-r6.mjs';
import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
// TDG r8: closed noun-phrase identities, source kinds, local relatives and anaphors.
// No sites, corpus rows, sentence tables, provider access or external IO.
import {readEntityR3Name,readEntityR3Attribute} from './entity-slots-r3.mjs';
import {predicateBearing} from './predicate-classes-r5.mjs';
import {normalizeTDG as norm,normalizedView} from './normalization-r6.mjs';
const genericTypes=new Set(['service centre','service center','university','museum','library','restaurant','hospital','agency','council','organization','office','building','branch','campus','site','location','city']);
const descriptorHeads=['visitor entrance','entrance','galleries','service centre','service center','restaurant','shop','cafe','library','hospital','campus','site','branch','museum building','building','location','contact center','contact centre','office','admissions office','undergraduate admissions office','undergraduate admission','library building','museum location','contact'];
const namedRelationKinds=new Set(['location','branch','campus','site','office']);
function knownEntityOwner(s){assertNormalized(s);return /\b(?:university|college|school|academy|institute|museum|library|hospital|restaurant|agency|council|organization|office|theatre|theater|center|centre|laboratory|foundation|association|company|corporation)\b/iu.test(s);}
function namedRelation(s){assertNormalized(s);
 if(/\b(?:location|branch|campus|site|office)\s+(?:and|or)\b/iu.test(s))return null;
 const inverse=/^(.+?) (location|branch|campus|site|office) of (.+)$/iu.exec(s);
 if(inverse&&proper(inverse[1])&&proper(inverse[3]))return{raw:inverse[1]+' '+inverse[2],kind:norm(inverse[2]),name:inverse[1]};
 const possessive=/^(.+?)['’]s (.+)$/u.exec(s);
 if(possessive&&!knownEntityOwner(possessive[1]))return null;
 const body=possessive?possessive[2]:s;
 const m=/^(.+?) (location|branch|campus|site|office)$/iu.exec(body);
 return m&&proper(m[1])?{raw:body,kind:norm(m[2]),name:m[1]}:null;
}
function geographicName(s){assertNormalized(s);return !/\b(?:location|branch|campus|site|office)$/iu.test(s)&&proper(s);}
const officeDescriptions=new Set(['undergraduate admission','undergraduate admission office','undergraduate admissions office','graduate admissions office','admissions office','general office','office']);
function trimArticle(s){assertNormalized(s);return s.startsWith('the ')?s.slice(4):s;}
function proper(s){assertNormalized(s);const plain=readEntityR3Name(s);if(plain)return plain;const parts=s.split(' and ');if(parts.length!==2||!parts.every(x=>readEntityR3Name(x)))return null;const entityHead=/\b(?:academy|museum|hospital|library|office|university|restaurant|campus|branch|site|agency|council|organization)\b/u;if(parts.every(x=>entityHead.test(norm(x))))return null;return s;}
// R9: a typed anaphor is a checked relation to the selected identity.
function inferredType(d){assertSemanticRecord(d);
 const q=d.entityQualifierR8?.kind;if(q)return q;
 const r=d.entityReferenceR8?.reference;if(r?.entityType)return r.entityType;if(r?.description?.kind)return r.description.kind;
 const n=norm(d.entityName??d.entityReferenceR8?.name??'');
 if(/(?:^| )city hall(?: |$)/u.test(n))return 'building';
 for(const type of ['office','hospital','library','museum','restaurant','university','campus','branch','building','agency','council','organization','site'])if(new RegExp('(?:^| )'+type+'(?: |$)','u').test(n))return type;
 return null;
}
function compatibleType(selected,requested){assertNormalized(selected??'');assertNormalized(requested??'');
 return selected===requested||requested==='organization'&&['university','museum','library','restaurant','hospital','agency','council'].includes(selected)||requested==='branch'&&['library','restaurant'].includes(selected)||requested==='building'&&['library','museum','hospital'].includes(selected)||requested==='location'&&['library','museum','hospital','restaurant','branch','campus','site'].includes(selected);
}
function predicateInFiller(s,G){assertNormalized(s);return predicateBearing(s.replace(/^\d{1,6}\s+/u,''),G);}
function descriptor(s){assertNormalized(s);
 const n=norm(s);
 if(n==='main visitor entrance')return{raw:s,kind:'entrance',scope:'visitor',selection:'main'};
 const physical=/^(main|original)(?: (.+?))? (library building|museum location)$/u.exec(n);
 if(physical){const original=/^(main|original)(?: (.+?))? (library building|museum location)$/u.exec(s);const name=original?.[2];if(name&&!proper(name))return null;return{raw:s,kind:physical[3]==='library building'?'building':'location',entityType:physical[3].split(' ')[0],selection:physical[1],...(name?{name}:{})};}
if(officeDescriptions.has(n))return {raw:s,kind:'office'};
 for(const head of descriptorHeads){if(n===norm(head)&&genericTypes.has(n))return{raw:s,kind:n};if(!n.endsWith(' '+norm(head)))continue;
  const cut=normalizedView(s).rawSpan(n.length-norm(head).length,n.length)[0];
  let body=s.slice(0,cut).trim(),selection;
  if(/^(?:main|original)(?: |$)/u.test(body)){selection=body.split(' ')[0];body=body.slice(selection.length).trim();}
  if(!body&&selection&&genericTypes.has(norm(head)))return{raw:s,kind:norm(head),selection};
  if(namedRelationKinds.has(norm(head))&&/\b(?:and|or)\b/iu.test(body))continue;
  if(!proper(body))continue;return{raw:s,kind:norm(head),name:body,...(selection?{selection}:{})};
 }
 return null;
}
function identity(s){assertNormalized(s);
 let clean=trimArticle(s),n=norm(clean);if(genericTypes.has(n))return{name:clean,reference:{kind:'site_bound_description',entityType:n}};
 if(['client service centre','client service center'].includes(n))return{name:clean,reference:{kind:'site_bound_description',entityType:'service centre',scope:'client'}};
 if(officeDescriptions.has(n))return{name:clean,reference:{kind:'site_bound_description',entityType:'office',description:n}};
 // A closed relation to a named parent keeps the complete ordered identity.
 const poss=/^(.+?)['’]s (.+)$/u.exec(clean);
 if(poss&&proper(poss[1])){const d=descriptor(poss[2]);if(d)return d.selection&&!(d.kind==='office'&&!d.name)?{name:clean,reference:{kind:'named_parent_description',parent:poss[1],description:d}}:{name:clean};}
 const galleries=/^(.+?) galleries$/u.exec(clean);if(galleries&&proper(galleries[1]))return{name:clean,reference:{kind:'named_parent_description',parent:galleries[1],description:{raw:'galleries',kind:'galleries'}}};
 const d=descriptor(clean);if(d?.selection)return{name:clean,reference:{kind:'site_bound_description',description:d}};
 if(proper(clean))return{name:clean};return null;
}
const pageKinds={
 'branch page':'branch','branch location page':'branch_location','individual branch information page':'individual_branch_information',
 'campus information section':'campus_information','campus contact page':'campus_contact',
 'main contact page':'main_contact','general contact page':'general_contact','admissions contact page':'admissions_contact',
 'contact page':'contact','contact information page':'contact','contact information':'contact','contact':'contact',
 'university contact page':'university_contact','university contact':'university_contact',
 'location page':'location','locations page':'location','location information page':'location','location information':'location','location':'location','locations':'location',
 'branch information page':'branch_information','branch information':'branch_information',
 'hospital information page':'hospital_information','hospital information':'hospital_information','hospital location page':'hospital_location','hospital location':'hospital_location',
 'library location page':'library_location','library location':'library_location',
 'visitor information page':'visitor_information','visitor information':'visitor_information',
 'visitor directions page':'visitor_directions','visitor directions':'visitor_directions',
 'directions page':'directions','directions pages':'directions','directions':'directions',
 'visit information':'visit_information','visit page':'visit','visit':'visit','visitor page':'visitor','visitor':'visitor',
 'undergraduate admissions contact page':'undergraduate_admissions_contact','undergraduate admissions contact':'undergraduate_admissions_contact'
};
function sourcePage(s){assertNormalized(s);if(pageKinds[s])return {kind:pageKinds[s],owner:{kind:'bound_site'},publicListing:false};
 const initial=/^(?:the )?(official|public) (.+)$/u.exec(s);if(initial){const page=sourcePage(initial[2]);return page?{...page,...(initial[1]==='official'?{officialAuthority:true}:{publicListing:true})}:null;}
 // A named parent's branch qualifier belongs to the selected entity, not only
 // to the page-kind label. Preserve the complete identity and typed relation.
 const related=/^(?:the )?(.+?['’]s .+?) (location|branch|campus|site|office) (page|contact page|information page)$/u.exec(s);
 const relatedModifier=related&&/^(?:own|official|public|published)(?: (?:own|official|public|published))*$/u.test(related[1].split(/['’]s /u).at(-1));
 if(related&&!relatedModifier){const owner=related[1]+' '+related[2];if(!proper(related[1].split(/['’]s /u)[0])||!namedRelation(owner))return null;const kind=related[2]+' '+related[3];return {kind:pageKinds[kind]??kind.replace(/ page$/u,'').replaceAll(' ','_'),owner:{kind:'named_publisher',name:owner},publicListing:false};}
 // A bare X location/branch page is ambiguous between a page kind and a
 // named site when no independent entity head resolves the owner.
 const direct=/^(?:the )?(.+?) (location|branch|campus|site|office) (?:contact |information )?page$/u.exec(s);
 if(direct&&!direct[1].endsWith("'s")&&!direct[1].endsWith('’s')&&proper(direct[1])&&!inferredType({entityName:direct[1]}))return null;
 // Select a full named owner before splitting possessives inside its identity.
 const named=/^(.+?) (branch page|campus contact page|contact information|location information|visitor information|contact page|location page|visitor page|page)$/u.exec(s);
 if(named){let name=trimArticle(named[1]).replace(/['’]s$/u,''),official=false;if(name.startsWith('official ')){official=true;name=name.slice(9);}const id=identity(name);if(id&&!id.reference){const kind=pageKinds[named[2]]??'entity_page';return {kind,owner:{kind:'named_publisher',name:id.name},publicListing:false,...(official?{officialAuthority:true}:{})};}}
 let body=s,officialAuthority=false,publicListing=false,owner={kind:'bound_site'};
 let n=norm(body);let seen=new Set();
 // Owner precedes its closed qualifiers; no punctuation/wildcard tail admitted.
 const possessive=/^(its|(?:that|the) (?:restaurant|library|museum|university|hospital|agency|council|site|organization|location|office|city)|[^,;]+?)['’]s\s+/u.exec(body);
 if(possessive){const raw=possessive[1];body=body.slice(possessive[0].length);const g=/^(?:the|that) (\w+)$/u.exec(raw);if(g&&genericTypes.has(g[1]))owner={kind:raw.startsWith('that ')?'selected_entity':'bound_site',...(g[1]!=='site'?{entityType:g[1]}:{})};else{const id=identity(raw);if(!id)return null;owner={kind:'named_publisher',name:id.name};}}
 else if(/^its\s+/u.test(body)){owner={kind:'bound_site'};body=body.replace(/^its\s+/u,'');}
 else if(/^the\s+/u.test(body))body=body.replace(/^the\s+/u,'');
 for(;;){const m=/^(official|own|public|published)\s+/u.exec(norm(body));if(!m)break;if(seen.has(m[1]))return null;seen.add(m[1]);body=body.slice(normalizedView(body).rawSpan(0,m[0].length)[1]);if(m[1]==='official')officialAuthority=true;if(m[1]==='public')publicListing=true;}
 n=norm(body);const pieces=n.split(' or ');let kinds=[];
 if(pieces.length>2)return null;
 if(pieces.length===2){const tail=/\s+(page|pages|information)$/u.exec(pieces[1])?.[0]??'';for(let i=0;i<pieces.length;i++){const p=pieces[i],kind=pageKinds[p]??pageKinds[p+tail];if(!kind)return null;kinds.push(kind);}}
 else {const kind=pageKinds[n];if(kind)kinds=[kind];else{
  // Named entity page: named identity is the source owner, not an inferred site.
  const m=/^(.+?)(?:['’]s)? (location|contact|hospital information|library location|visitor|visitor information) page$/u.exec(body);
  const generic=/^(.+?) page$/u.exec(body);let id=m?identity(trimArticle(m[1])):generic?identity(trimArticle(generic[1])):null;
  if(!id||id.reference?.kind==='site_bound_description')return null;
  if(owner.kind!=='bound_site')return null;owner={kind:'named_publisher',name:id.name};kinds=[m?pageKinds[m[2]]??m[2].replaceAll(' ','_'):'entity_page'];
 }}
 return{kind:kinds.length===1?kinds[0]:'one_of',...(kinds.length>1?{alternatives:[...new Set(kinds)]}:{}),owner,publicListing,...(officialAuthority?{officialAuthority:true}:{})};
}
const exclusionHeads={
 'the cafe':{kind:'entity_kind',value:'cafe'},'another location':{kind:'other_location'},
 'systemwide contact numbers':{kind:'contact_scope',value:'systemwide'},
 "an individual admission officer's email address":{kind:'individual_contact',value:'admission_officer',role:'organizational_email'},
 'a specialty department number':{kind:'contact_scope',value:'specialty_department',role:'phone'}
};
function exclusion(s){assertNormalized(s);const m=/^(?:rather than|excluding) (.+)$/u.exec(norm(s));if(!m)return null;const parts=m[1].split(' or '),values=parts.map(p=>exclusionHeads[p]);return parts.length<=2&&values.every(Boolean)?values:null;}
const contactPurposesR9=['general restaurant enquiries','general restaurant inquiries','general museum inquiries','passenger inquiries','general admissions questions','general enquiries','general visitor enquiries','general admissions enquiries','general admission inquiries','undergraduate admissions enquiries'];
export function readEntityR8Slot(type,s,context={},G={}){assertNormalized(s);
 switch(type){
 case 'entityAttributesR3':{const n=norm(s);const scoped=/^(regular )?(monday|tuesday|wednesday|thursday|friday|saturday|sunday) (dinner|lunch|breakfast|service|visitor) (opening hours|opening and closing times|hours)$/u.exec(n);if(scoped){const a=readEntityR3Attribute((scoped[1]??'')+scoped[2]+' '+scoped[4]);return a?[{...a,scope:scoped[3]}]:null;}const m=/^regularly published (opening hours|opening and closing times) for (monday|tuesday|wednesday|thursday|friday|saturday|sunday)s?$/u.exec(n);if(m){const a=readEntityR3Attribute('regular '+m[1]+' for '+m[2]);return a?[{...a,publicationRequiredR9:true}]:null;}if(/(?:^| )published(?: |$)/u.test(n)){const a=readEntityR3Attribute(s);return a?[{...a,publicationRequiredR9:true}]:null;}return null;}
 case 'entityReferenceR8':return identity(s);
 case 'entityQualifierR8':return descriptor(trimArticle(s));
 case 'entityVenueR9':return proper(s)?s:null;
 case 'entityLocalityR10':return norm(s)==='downtown'?'downtown':null;
 case 'entityNearR10':return geographicName(s)?{relation:'near',name:s}:null;
 case 'entityReferenceAnaphorR8':{const n=norm(s);return /^(?:(?:that|the) (?:library|branch|office|building|hospital|museum|restaurant|university|location|campus|site)|the organization)$/u.test(n)?{raw:s,entityType:n.split(' ').at(-1)}:null;}
 case 'entitySourcePageR8':return sourcePage(s);
 case 'entityExclusionR8':return exclusion(s);
 case 'entityContactPurposeR8':{const n=norm(s);return contactPurposesR9.includes(n)?n:null;}
 case 'entityStreetR8':return !predicateInFiller(s,G)&&/^\d{1,6} \p{L}[\p{L}\p{M} .'-]+(?:drive|street|road|avenue|lane|boulevard|way)$/u.test(s)?s:null;
 case 'entityLocationR8':{const parts=s.split(', ');return parts.length<=2&&parts.every(x=>geographicName(x))?s:null;}
 case 'entityPhoneReadbackR8':return /^(?:that|the) number$/u.test(norm(s))?'phone':null;
 default:return null;
 }
}
export function resolveEntityR8(d,site){assertSemanticRecord(d);
 if(d.entityVenueR8&&d.attributes?.some(a=>a.role==='person_title'))throw Error('venue_not_title_organization_r9');
 if(d.entityContactPurposeR8==='general enquiries'&&d.attributes?.every(a=>!a.purpose)){d.entityAttributePurpose='general enquiries';delete d.entityContactPurposeR8;}
 if(d.entitySourcePronounNavigationR9&&d.attributes?.length>1)throw Error('unsupported_multiattribute_publisher_anaphor_r9');
 if(d.entityCity&&d.sourcePage){if(d.entityLocationR8&&d.entityLocationR8!==d.entityCity)throw Error('conflicting_entity_location');d.entityLocationR8=d.entityCity;delete d.entityCity;}
 if(d.attributes?.some(a=>a.publicationRequiredR9)){d.attributes=d.attributes.map(a=>{const {publicationRequiredR9,...rest}=a;return rest});d.sourcePageRelationR7='published_on';}
 if(d.entityQualifierOnlyR9&&!d.entityName&&!d.entityReferenceR8){const type=d.sourcePage?.owner?.entityType??d.entityQualifierR8?.kind;if(!type)throw Error('unbound_entity_qualifier_r9');d.entityReferenceR8={name:type,reference:{kind:'site_bound_description',entityType:type}};}
 if(d.entityBoundPublisherR9&&!d.entityName&&!d.entityReferenceR8){if(!d.sourcePage)throw Error('unbound_entity_publisher_r9');const owner=d.sourcePage.owner;if(owner.kind==='named_publisher')d.entityName=owner.name;else {const type=owner.entityType??'organization';d.entityReferenceR8={name:type,reference:{kind:'site_bound_description',entityType:type}};}}
 if(d.entityAddressComponentsR9){if(d.attributes?.length!==1||d.attributes[0].role!=='address')throw Error('unbound_address_components_r9');d.attributes=d.attributes.map(a=>({...a,includeCity:true,includePostalCode:true}));}
 if(d.entityPublisherTypeR9){if(!d.sourcePage)throw Error('unbound_publisher_type_r9');if(d.sourcePage.owner.entityType&&d.sourcePage.owner.entityType!==d.entityPublisherTypeR9)throw Error('incompatible_publisher_type_r9');d.sourcePage.owner={...d.sourcePage.owner,entityType:d.entityPublisherTypeR9};}

 if(d.entityLocationR8&&!d.sourcePage&&!d.entityQualifierR8){if(d.entityCity&&d.entityCity!==d.entityLocationR8)throw Error('conflicting_entity_geography');d.entityCity=d.entityLocationR8;delete d.entityLocationR8;}
 // R10 geographical syntax never licenses a named branch head.
 for(const value of [d.entityCity,d.entityLocationR8])if(value&&/\b(?:location|branch|campus|site|office)$/iu.test(value))throw Error('ambiguous_geography_named_relation');
 if(d.entityVenueR8){const relation=namedRelation(d.entityVenueR8);if(relation){if(d.entityQualifierR8&&canonical(d.entityQualifierR8)!==canonical(relation))throw Error('conflicting_named_relation');d.entityQualifierR8=relation;delete d.entityVenueR8;}}
 if(d.entityPublicationQuestionR8)d.sourcePageRelationR7='published_on';
 if(d.entitySourceNavigationR8&&d.sourcePage?.owner?.kind==='named_publisher'){
  const owner=d.sourcePage.owner.name,type=d.entityReferenceR8?.reference?.entityType??d.entityAnaphorR8?.entityType;
  if(type){const ownerType=inferredType({entityName:owner});if(ownerType&&!compatibleType(ownerType,type))throw Error('incompatible_source_entity_anaphor_r9');d.entityReferenceR8={name:owner,reference:{kind:'source_owner',name:owner,entityType:type}};d.entityName=owner;d.entityAnaphorBindingR9={entityType:type,entityName:owner,selectedType:ownerType,...(!ownerType?{agreement:'required',requirement:'selected_entity_type'}:{})};}
  else if(d.entityReferenceR8){const m=/^(.+?)['’]s (office)$/u.exec(d.entityReferenceR8.name);if(m&&owner.endsWith(' '+m[1])){d.entityReferenceR8={name:owner+"'s "+m[2],reference:{kind:'named_parent_description',parent:owner,description:{raw:m[2],kind:m[2]}}};d.entityName=d.entityReferenceR8.name;}}
 }
 if(d.entityReferenceR8){if(d.entityName&&d.entityName!==d.entityReferenceR8.name)throw Error('conflicting_entity_reference');d.entityName=d.entityReferenceR8.name;}
 if(d.entitySourceNavigationR8&&!d.entityName&&!d.entityReferenceR8&&d.sourcePage?.owner?.entityType){const type=d.sourcePage.owner.entityType;d.entityReferenceR8={name:type,reference:{kind:'site_bound_description',entityType:type}};d.entityName=type;}
 if(d.entitySourceNavigationR8){if(!d.sourcePage)throw Error('unbound_entity_source_navigation');if(!d.entityName&&d.sourcePage.owner.kind==='named_publisher')d.entityName=d.sourcePage.owner.name;}
 if(d.entityAnaphorR8){
  if(!d.entityName)throw Error('unbound_entity_anaphor_r8');
  const selected=inferredType({entityName:d.entityName,entityQualifierR8:d.entityQualifierR8});if(selected&&!compatibleType(selected,d.entityAnaphorR8.entityType))throw Error('incompatible_entity_anaphor_r9');
  if(!selected&&d.sourcePage?.owner?.kind!=='named_publisher')throw Error('unbound_entity_type_r9');
  d.entityAnaphorBindingR9={entityType:d.entityAnaphorR8.entityType,entityName:d.entityName,selectedType:selected,...(selected!==d.entityAnaphorR8.entityType?{agreement:'required',requirement:'selected_entity_type'}:{})};
 }
 const ownerType=d.sourcePage?.owner?.kind==='selected_entity'&&d.sourcePage.owner.entityType,selectedType=inferredType(d);
 if(ownerType&&selectedType&&!compatibleType(selectedType,ownerType)&&!(['office','campus','branch','site','building'].includes(selectedType)&&['university','city','organization'].includes(ownerType)))throw Error('incompatible_source_owner_type_r9');
 if((d.entityPublicationR8||d.sourcePageRelationR7==='published_on'&&(d.entityQualifierR8||d.entityContactPurposeR8||d.attributes?.some(a=>a.selectionBasis)))&&!d.sourcePage)d.sourcePage={kind:'website',owner:{kind:'bound_site'},publicListing:false};
 if(d.entityPublicationR8)d.sourcePageRelationR7='published_on';
 if(d.entityPublishedSourceR8){if(!d.sourcePage)throw Error('unbound_publication_source');d.sourcePageRelationR7='published_on';}
 if(d.entityContactPurposeR8){if(!d.attributes?.length||d.attributes.some(a=>!['phone','organizational_email'].includes(a.role)))throw Error('incompatible_contact_purpose');d.attributes=d.attributes.map(a=>({...a,inquiryPurpose:d.entityContactPurposeR8}));}
 if(d.entityPhoneReadbackR8&&(!d.attributes?.some(a=>a.role==='phone')||d.attributes.some(a=>a.role!=='phone')))throw Error('unbound_phone_readback');
 if(d.entityHourDayR8){if(d.attributes?.length!==1||d.attributes[0].role!=='hours')throw Error('unbound_weekday_schedule');d.attributes=d.entityHourDayR8;}
 if(d.entityVisitorAddressR8){if(d.attributes?.length!==1||d.attributes[0].role!=='address')throw Error('unbound_visitor_address');d.attributes=d.attributes.map(a=>({...a,basis:'visitor'}));}
 if(d.entityReturnFullR8&&(!d.attributes?.some(a=>a.role==='address')||d.attributes.some(a=>a.role!=='address')))throw Error('unbound_full_address_readback');
 if(d.entityVisitorScopeR10){if(!d.attributes?.every(a=>a.role==='hours'))throw Error('incompatible_visitor_schedule');d.attributes=d.attributes.map(a=>({...a,scope:'visitor'}));}
 if(d.entityNearR10&&!d.entityName)throw Error('unbound_entity_geography');
 if(d.entityName){const possessive=/^(.+?)['’]s (.+?) (location|branch|campus|site|office)$/iu.exec(d.entityName);if(possessive&&proper(possessive[2])&&!knownEntityOwner(possessive[1]))throw Error('ambiguous_named_relation_possessive_owner');if(/\b(?:location|branch|campus|site|office)\s+(?:and|or)\b/iu.test(d.entityName))throw Error('ambiguous_coordinated_named_relations');if(/ (?:location|branch|campus|site|office)$/iu.test(d.entityName)&&(d.entityName.match(/['’]s /gu)??[]).length>1)throw Error('ambiguous_named_relation_possessive');d.entityNamedRelationR10=namedRelation(d.entityName);}
 if(d.entityQualifierR8&&d.entityNamedRelationR10&&canonical(d.entityQualifierR8)!==canonical(d.entityNamedRelationR10))throw Error('conflicting_named_relation');
 if(d.entityQualifierR8&&d.attributes?.some(a=>a.role==='person_title'))throw Error('branch_not_title_organization');
 if(d.entityQualifierR8&&!d.entityName)throw Error('unbound_entity_qualifier');
 if(d.entityExclusionsR8&&!d.entityName)throw Error('unbound_entity_exclusion');
 if(d.entityStreetR8&&!d.entityName)throw Error('unbound_entity_street');
 return d;
}
export function finishEntityR8(d,c,site,add){assertSemanticRecord(d);assertSemanticRecord(c);
 if(c.entity){
  const predicates=[];
  if(d.entityReferenceR8?.reference)predicates.push({kind:'reference',value:d.entityReferenceR8.reference});
  if(d.entityAnaphorBindingR9)predicates.push({kind:'anaphor_binding',value:d.entityAnaphorBindingR9});
  if(d.entityQualifierR8)predicates.push({kind:'branch',value:d.entityQualifierR8});
  else if(d.entityNamedRelationR10)predicates.push({kind:'branch',value:d.entityNamedRelationR10});
  if(d.entityNearR10)predicates.push({kind:'geography',value:d.entityNearR10});
  if(d.entityExclusionsR8)predicates.push({kind:'exclusions',value:d.entityExclusionsR8});
  if(d.entityDirectPhoneR8)predicates.push({kind:'direct_contact',value:'phone'});
  for(const a of c.attributes){if(a.officialAuthority)predicates.push({kind:'attribute_authority',value:{role:a.role,authority:'official'}});if(a.addressSelection)predicates.push({kind:'attribute_selection',value:{role:a.role,selection:a.addressSelection}});}
  if(predicates.length){c.entityPredicates=predicates.map(p=>({...p,site:structuredClone(site),witness:{kind:'entity_predicate',required:true,structured:true}}));for(const predicate of c.entityPredicates)add('ENTITY_PREDICATE',{predicate});}
  if(d.entityLocalityR10)c.entity.disambiguators.locality=d.entityLocalityR10;
  if(d.entityStreetR8)c.entity.disambiguators.street=d.entityStreetR8;
  if(d.entityVenueR8)c.entity.disambiguators.venue=d.entityVenueR8;
  if(d.entityLocationR8){delete c.entity.disambiguators.city;c.entity.disambiguators.location=d.entityLocationR8;}
  const e=c.obligations.find(o=>o.kind==='ENTITY');if(e){e.name=c.entity.name;e.disambiguators=structuredClone(c.entity.disambiguators);}
 }
 if(d.sourcePage?.alternatives){for(const p of c.sourcePages??[])p.alternatives=structuredClone(d.sourcePage.alternatives);for(const o of c.obligations.filter(x=>x.kind==='SOURCE_PAGE'))o.page.alternatives=structuredClone(d.sourcePage.alternatives);}
 if(c.entityPredicates?.length||d.entityReferenceR8?.reference||d.entityQualifierR8||d.entityExclusionsR8||d.entityContactPurposeR8||d.entityStreetR8||d.entityVenueR8||d.sourcePage?.alternatives){c.schema='apc-task-contract.draft-r8';c.source.push('D-307 TDG-r8 typed entity references, publication and source alternatives');}
}
const canonical=x=>JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a.localeCompare(b))):v);
export function entityInvariantR8(c){assertSemanticRecord(c);
 const errors=[];for(const p of c.sourcePages??[]){if(p.kind==='one_of'&&(!Array.isArray(p.alternatives)||p.alternatives.length!==2||new Set(p.alternatives).size!==2||p.alternatives.some(k=>typeof k!=='string'||k==='one_of')))errors.push('invalid_source_page_alternatives');}
 const ps=c.entityPredicates??[],os=(c.obligations??[]).filter(o=>o.kind==='ENTITY_PREDICATE');
 if(!Array.isArray(ps)||ps.length!==os.length)errors.push('unmirrored_entity_predicates');
 for(const p of ps){
  if(!c.entity||canonical(p.site)!==canonical(c.site)||canonical(p.witness)!==canonical({kind:'entity_predicate',required:true,structured:true})||!os.some(o=>canonical(o.predicate)===canonical(p)))errors.push('unbound_entity_predicate');
  if(!['reference','branch','exclusions','direct_contact','attribute_authority','attribute_selection','anaphor_binding','geography'].includes(p.kind))errors.push('invalid_entity_predicate_kind');
  if(p.kind==='anaphor_binding'&&(!p.value?.entityType||p.value.entityName!==c.entity?.name||!(p.value.selectedType?compatibleType(p.value.selectedType,p.value.entityType):p.value.agreement==='required'&&p.value.requirement==='selected_entity_type')))errors.push('invalid_anaphor_binding');
  if(p.kind==='reference'&&(!['site_bound_description','named_parent_description','source_owner'].includes(p.value?.kind)||p.value.kind==='source_owner'&&!c.sourcePages?.some(s=>s.owner?.name===p.value.name)))errors.push('invalid_entity_reference');
  if(p.kind==='branch'&&(!p.value?.raw||!p.value.kind||p.value.selection&&!['main','original'].includes(p.value.selection)))errors.push('invalid_entity_branch');
  if(p.kind==='geography'&&(!['near'].includes(p.value?.relation)||!geographicName(p.value?.name??'')))errors.push('invalid_entity_geography');
  if(p.kind==='branch'&&namedRelationKinds.has(p.value?.kind)&&p.value?.name&&Object.values(c.entity?.disambiguators??{}).some(v=>norm(v)===norm(p.value.name)))errors.push('named_relation_coerced_to_geography');
  if(p.kind==='exclusions'&&(!Array.isArray(p.value)||!p.value.length||p.value.some(v=>!['entity_kind','other_location','contact_scope','individual_contact'].includes(v.kind))))errors.push('invalid_entity_exclusions');
  if(p.kind==='direct_contact'&&(p.value!=='phone'||!c.attributes.some(a=>a.role==='phone')))errors.push('invalid_direct_contact');
  if(p.kind==='attribute_authority'&&!c.attributes.some(a=>a.role===p.value?.role&&a.officialAuthority&&p.value.authority==='official'))errors.push('unbound_attribute_authority');
  if(p.kind==='attribute_selection'&&!c.attributes.some(a=>a.role===p.value?.role&&a.addressSelection===p.value?.selection&&a.role==='address'&&p.value.selection==='main'))errors.push('unbound_address_selection');
 }
 for(const a of c.attributes??[]){if(a.officialAuthority&&!ps.some(p=>p.kind==='attribute_authority'&&p.value.role===a.role))errors.push('missing_attribute_authority');if(a.addressSelection&&!ps.some(p=>p.kind==='attribute_selection'&&p.value.role===a.role))errors.push('missing_address_selection');if(a.inquiryPurpose&&(!['phone','organizational_email'].includes(a.role)||!contactPurposesR9.includes(a.inquiryPurpose)))errors.push('invalid_inquiry_purpose');}
 return errors;
}
