import {assertSemanticRecord} from './normalization-r6.mjs';
import {assertNormalized,opaqueNameCandidate} from './normalization-r6.mjs';
// R9 soundness extension of R8 typed search constituents. No IO, task IDs, site lists or corpus lookups.
import {normalizeTDG as norm} from './normalization-r6.mjs';
import {typeNoun} from './type-noun-r14.mjs';
import {readEntityR3Name} from './entity-slots-r3.mjs';
import {predicateBearing} from './predicate-classes-r5.mjs';
// The proposal's own verbatim type when both canonical singulars match.
const seededKind=(noun,context)=>context?.typeNoun&&noun.singular!==null
 &&noun.singular===typeNoun({op:'canonical',noun:context.typeNoun}).singular?context.typeNoun:null;
const linkTargetAgrees=(target,type)=>(assertNormalized(target??''),assertNormalized(type??''),target===type||target==='university page'&&['page','website page'].includes(type));
// Search publisher strings have no representation for named physical-site
// relations. They must not absorb a relation head as opaque publisher text.
const namedLocationHead=s=>(assertNormalized(s??'','namedLocationHead'),typeof s==='string'&&/\b(?:locations?|branch(?:es)?|campus(?:es)?|sites?|offices?)\b/iu.test(s));
const languages={english:'en',french:'fr',spanish:'es',german:'de',italian:'it',portuguese:'pt',dutch:'nl',japanese:'ja',korean:'ko',chinese:'zh',arabic:'ar',hindi:'hi',armenian:'hy',russian:'ru'};
const distinctIdentity=type=>(assertNormalized(type,'distinctIdentity'),/(?:page|webpage)$/u.test(type)?'page_url_without_fragment':'result_identity');
const populations={
 'page result':'page','page results':'page','product result':'product','product results':'product',
 'collection record':'collection record','collection records':'collection record',
 'encyclopedia entry':'encyclopedia entry','encyclopedia entries':'encyclopedia entry',
 'business result':'business listing','business results':'business listing',
 'library website result':'library page','library website results':'library page',
 'website page result':'website page','website page results':'website page',
 'research news':'research news','university page':'university page','university pages':'university page',
 'website page':'website page','website pages':'website page','library page':'library page','library pages':'library page',
 'museum page':'museum page','museum pages':'museum page','documentation page':'documentation page','documentation pages':'documentation page',
 'documentation result':'documentation page','documentation results':'documentation page','website result':'website page','website results':'website page',
 'artwork result':'artwork','artwork results':'artwork','book record':'book record','book records':'book record',
 'business listing':'business listing','business listings':'business listing'
};
const titled={
 'library page title':'library page','library page titles':'library page',
 'museum page title':'museum page','museum page titles':'museum page',
 'section title':'section','section titles':'section',
 'article title':'article','article titles':'article','article headline':'article','article headlines':'article',
 'news headline':'news','news headlines':'news','research news headline':'research news','research news headlines':'research news',
 'page title':'page','page titles':'page','university page title':'university page','university page titles':'university page',
 'website page title':'website page','website page titles':'website page','documentation result title':'documentation page','documentation result titles':'documentation page',
 'documentation page title':'documentation page','documentation page titles':'documentation page',
 'product name':'product','product names':'product','recipe title':'recipe','recipe titles':'recipe','recipe name':'recipe','recipe names':'recipe',
 'business name':'business listing','business names':'business listing'
};
export function readSearchR8Slot(type,s,context,G){assertNormalized(s);
 const n=norm(s);
 const searchKinds={...(G.search_types_v2??{}),...(G.constituentLexicons?.search_kind_aliases??{}),...populations};
 const extraKinds={'webpage result':'webpage','webpage results':'webpage'};
 const extraTitled={'webpage title':'webpage','webpage titles':'webpage','web page title':'webpage','web page titles':'webpage','story title':'story','story titles':'story'};
 if(type==='searchLanguageR10')return languages[n]??null;
 if(type==='searchSectionR10')return ({documentation:'documentation',collection:'collection',collections:'collection',catalog:'catalog',catalogue:'catalog',website:'website',recipes:'recipe',products:'product',books:'book',stories:'story'})[n]??null;
  // DR-121 R1/R2: a generic noun never reads as a kind; the closed lexicons stay
  // first, and the walk's kind vocabulary opens only for the binding's own
  // proposed type noun (context.typeNoun) — an unseeded walk is unchanged.
  if(type==='searchSelectedTypeR10'){const noun=typeNoun({op:'canonical',noun:s});if(noun.generic)return null;return searchKinds[n]??extraKinds[n]??seededKind(noun,context);}
  if(type==='searchKindR10')return extraKinds[n]??null;
  if(type==='searchTitledKindR10')return extraTitled[n]??null;
  if(type==='searchAnyKindR10'){const noun=typeNoun({op:'canonical',noun:s});if(noun.generic)return null;return searchKinds[n]??extraKinds[n]??seededKind(noun,context);}
 if(type==='searchAnyTitledKindR10')return titled[n]??extraTitled[n]??null;
 if(type==='searchDisplayAttributesR10'){
  const dict={...(G.output_attributes_v2??{}),...(G.constituentLexicons?.output_attribute_aliases??{}),'displayed brand':{role:'brand',basis:'displayed',forTypes:['product']},'displayed brands':{role:'brand',basis:'displayed',forTypes:['product']}};
  const parts=n.split(/,?\s+and\s+|,\s*(?:and\s+)?|\s*\+\s*|\s+along with (?:their )?/u).map(x=>x.replace(/^(?:their|the|each|its) /u,''));
  if(!parts.some(x=>/^(?:displayed )?brands?$/u.test(x)))return null;
  const values=parts.map(x=>dict[x]);
  return values.every(Boolean)?values.map(v=>typeof v==='string'?{role:v}:structuredClone(v)):null;
 }
 if(type==='searchTypedLinkAttributesR9'){
  const kinds={...(G.search_types_v2??{}),...(G.constituentLexicons?.search_kind_aliases??{}),...populations,...titled,'university website':'university page'};
  for(const [kind,forms] of Object.entries(G.member_types??{}))for(const form of forms)if(!kinds[form])kinds[form]=kind==='clinic'?'health clinic':forms[0];
  const targetType=x=>{const key=x.replace(/^the /u,'');return key==='university'?'university page':kinds[key]??kinds[key.replace(/ pages?$/u,'')]??null;};
  let hostname;try{const site=context.site??context.website;const raw=typeof site==='object'?site.hostname:site;hostname=new URL(raw.includes('://')?raw:'https://'+raw).hostname;}catch{return null;}
  const boundSite=x=>[hostname,'https://'+hostname,'http://'+hostname].includes(x);
  const chain=/^(?:links?|urls?) (?:to|for) (.+?) (?:on|from) (.+)$/u.exec(n);
  if(chain&&targetType(chain[1])&&boundSite(chain[2]))return [{role:'url',targetType:targetType(chain[1]),unresolvedLinkRelation:'chained_site_scope'}];
  // `to` names the link target; `on/from` name the link source. A different
  // hostname is not authorized by a known-site phrase or a spelling alias.
  const relation=/^(?:(.+?) )?(?:links?|urls?) (to|on|from|for) (.+)$/u.exec(n);
  if(relation&&boundSite(relation[3])){
   const a={role:'url',[relation[2]==='to'?'targetSite':'sourceSite']:hostname};
   if(relation[2]==='for')a.unresolvedLinkRelation='for';
   if(relation[1]){a.targetType=targetType(relation[1]);if(!a.targetType)return null;}
   return [a];
  }
  const suffix=/^(.+?) (?:links?|urls?)$/u.exec(n);
  if(suffix&&suffix[1].startsWith(hostname+' ')&&targetType(suffix[1].slice(hostname.length+1)))return [{role:'url',targetType:targetType(suffix[1].slice(hostname.length+1)),sourceSite:hostname,unresolvedLinkRelation:'named_site_type_scope'}];
  if(suffix&&boundSite(suffix[1]))return [{role:'url',targetSite:hostname}];
  const reverse=/^(?:links?|urls?) (?:to|for) (.+)$/u.exec(n);
  const possessive=reverse&&/^(?:its|their) (.+)$/u.exec(reverse[1]);
  if(possessive&&targetType(possessive[1]))return [{role:'url',targetType:targetType(possessive[1]),unresolvedLinkRelation:'possessive_target_scope'}];
  const target=targetType(reverse?.[1]??suffix?.[1]??'');
  return target?[{role:'url',targetType:target}]:null;
 }
 if(type==='searchBookNameR9')return predicateBearing(s,G)?null:readEntityR3Name(s);
 if(type==='searchKindR8')return populations[n]??null;
 if(type==='searchTitledKindR8')return titled[n]??null;
 if(type==='searchPublisherR8'){
  if(predicateBearing(s,G)||namedLocationHead(s))return null;
  if(Object.hasOwn(languages,n))return null;
  const name=readEntityR3Name(s);if(!name)return null;
  // Closed class of kind heads never becomes a made-up proper publisher.
  if(/^(?:the|its|their|own|matching|university|website|library|museum|documentation|product|recipe|article|news|research|book|business|organic|result|page)(?:\s|$)/iu.test(s))return null;
  return name;
 }
 if(type==='searchOptionalAttributeR8'){
  if(['section labels when shown','section labels if shown','section labels when displayed','section labels if displayed'].includes(n))return [{role:'section_label',presence:'if_displayed'}];
  return null;
 }
 if(type==='searchLocationR8'){
  const m=/^(\p{L}[\p{L}\p{M}'’ -]+),\s+(\p{L}[\p{L}\p{M}'’ -]+)$/u.exec(s);
  if(!m||predicateBearing(s,G)||!readEntityR3Name(m[1])||!readEntityR3Name(m[2]))return null;
  return s;
 }
 return null;
}
export function resolveSearchR8(d){assertSemanticRecord(d);
 if(d.mode!=='search')return d;
 let type=d.type;
 if(!type&&['product','recipe','documentation'].includes(d.section))type={product:'product',recipe:'recipe',documentation:'documentation page'}[d.section];
 if(d.searchSelectedTypeR8==='book'&&type==='record')type='book record';
 const section=d.section??(['book','recipe','story'].includes(d.searchSelectedTypeR8)?d.searchSelectedTypeR8:undefined);
 return type===d.type&&section===d.section?d:{...d,type,...(section?{section}:{})};
}
export function applySearchR8Requirements(d,c,site,add){assertSemanticRecord(d);assertSemanticRecord(c);
 // Also guard the older named-search-owner reader: its value is converted to
 // SOURCE_PAGE after this function, and otherwise bypasses searchPublisherR8.
 if(d.mode==='search'&&[d.searchPublisherR6,d.searchResultPublisherR8,d.searchOutputPublisherR8,d.sourcePage?.owner?.name,d.officialSearchOwnerR7?.name].some(namedLocationHead))throw Error('untyped_named_search_relation');
 const wanted=[];
 if(c.attributes.some(a=>a.unresolvedLinkRelation))throw Error('unresolved_link_relation');
 for(const [field,kind] of [['targetSite','link_target_site'],['sourceSite','link_source_site']])for(const value of new Set(c.attributes.filter(a=>a.role==='url'&&a[field]).map(a=>a[field]))){
  if(value!==site.hostname)throw Error('unbound_link_site');
  wanted.push({kind,value});
 }
 const linkTargets=[...new Set(c.attributes.filter(a=>a.role==='url'&&a.targetType).map(a=>a.targetType))];
 for(const target of linkTargets){
  if(!linkTargetAgrees(target,c.population.type))throw Error('conflicting_link_target_type');
  wanted.push({kind:'link_target_type',value:target});
 }
 const put=(kind,value)=>wanted.push({kind,value});
 if(d.searchExcludeSponsoredR10)put('excluded_sponsored',{beforeSelection:true});
 if(d.searchDistinctR10)put('distinct_results',{beforeSelection:true,identity:distinctIdentity(c.population.type)});
 if(d.searchLanguageR10)put('result_language',d.searchLanguageR10);
 for(const [field,kind] of [['searchSourceBookR9','source_book'],['searchResultScopeR9','result_scope'],['searchResultPublisherR8','result_publisher'],['searchOutputPublisherR8','link_publisher'],['searchDocumentVersionR8','documentation_version'],['searchExcludeTypeR8','excluded_type'],['searchUnlocalizedR8','unlocalized_search'],['searchOrganicR8','organic_results'],['searchExactOutputR8','display_literal'],['searchMatchingR8','query_match'],['searchVisibleR8','visible_results'],['searchSelectedTypeR8','selected_result_type']])if(d[field]!==undefined)put(kind,d[field]);
 if(!wanted.length)return;
 if(c.family!=='F-A'||c.method!=='prescribed_search')throw Error('unbound_search_requirement');
 if(d.searchOutputPublisherR8&&!c.attributes.some(a=>a.role==='url'))throw Error('unbound_link_publisher');
 if(d.searchSourceBookR9&&c.population.section!=='book')throw Error('unbound_book_search_source');
 if(d.searchResultScopeR9&&!['website'].includes(d.searchResultScopeR9))throw Error('invalid_search_result_scope');
 if(d.searchDocumentVersionR8&&c.population.section!=='documentation')throw Error('unbound_documentation_version');
 if(d.searchOrganicR8&&c.population.type!=='business listing')throw Error('unbound_organic_population');
 if(d.searchSelectedTypeR8&&!new Set([d.searchSelectedTypeR8,d.searchSelectedTypeR8+' record']).has(c.population.type))throw Error('conflicting_selected_result_type');
 c.searchRequirements=wanted.map(({kind,value})=>({kind,value,site:structuredClone(site),scope:'population',witness:{kind:'search_requirement',required:true,structured:true}}));
 for(const requirement of c.searchRequirements)add('SEARCH_REQUIREMENT',{requirement});
}
export function searchR8InvariantErrors(c){assertSemanticRecord(c);
 const stable=x=>JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
 const values=c.searchRequirements??[],obs=c.obligations.filter(o=>o.kind==='SEARCH_REQUIREMENT').map(o=>o.requirement),errors=[];
 if(c.family==='F-A'&&[...values.filter(v=>['result_publisher','link_publisher'].includes(v.kind)).map(v=>v.value),...(c.sourcePages??[]).map(p=>p.owner?.name),...(c.sourceAuthorities??[]).map(a=>a.owner?.name)].some(namedLocationHead))errors.push('untyped_named_search_relation');
 if(stable(values)!==stable(obs))errors.push('invalid_search_requirement_obligation');
 if(values.length&&(c.family!=='F-A'||c.method!=='prescribed_search'))errors.push('unbound_search_requirement');
 const kinds=new Set(['result_publisher','link_publisher','documentation_version','excluded_type','unlocalized_search','organic_results','display_literal','query_match','visible_results','selected_result_type','link_target_type','link_target_site','link_source_site','source_book','result_scope','excluded_sponsored','distinct_results','result_language']);
 if(values.some(v=>!kinds.has(v.kind)||v.scope!=='population'||stable(v.site)!==stable(c.site)||v.witness?.kind!=='search_requirement'||v.witness?.required!==true||v.witness?.structured!==true))errors.push('invalid_search_requirement');
 if(values.some(v=>v.kind==='link_publisher')&&!c.attributes.some(a=>a.role==='url'))errors.push('unbound_link_publisher');
 if(c.attributes.some(a=>a.role==='brand'&&(c.population.type!=='product'||a.basis!=='displayed')))errors.push('invalid_displayed_brand_attribute');
 for(const v of values){
  if(v.kind==='excluded_sponsored'&&(stable(v.value)!==stable({beforeSelection:true})))errors.push('invalid_sponsored_exclusion');
  if(v.kind==='distinct_results'&&(stable(v.value)!==stable({beforeSelection:true,identity:distinctIdentity(c.population.type)})))errors.push('invalid_distinct_result_requirement');
  if(v.kind==='result_language'&&!Object.values(languages).includes(v.value))errors.push('invalid_result_language');
  if(v.kind==='source_book'&&(c.population.section!=='book'||typeof v.value!=='string'||predicateBearing(v.value)||!readEntityR3Name(v.value)))errors.push('unbound_book_search_source');
  if(v.kind==='result_scope'&&v.value!=='website')errors.push('invalid_search_result_scope');
 }
 for(const a of c.attributes??[])if(a.role==='url'&&a.targetType){
  if(!linkTargetAgrees(a.targetType,c.population.type))errors.push('conflicting_link_target_type');
  if(!values.some(v=>v.kind==='link_target_type'&&v.value===a.targetType))errors.push('missing_link_target_requirement');
 }
 for(const v of values)if(v.kind==='link_target_type'&&(!c.attributes.some(a=>a.role==='url'&&a.targetType===v.value)||!linkTargetAgrees(v.value,c.population.type)))errors.push('unbound_link_target_requirement');
 for(const a of c.attributes??[]){
  if(a.unresolvedLinkRelation)errors.push('unresolved_link_relation');
  for(const [field,kind] of [['targetSite','link_target_site'],['sourceSite','link_source_site']])if(a[field]&&(a.role!=='url'||a[field]!==c.site.hostname||!values.some(v=>v.kind===kind&&v.value===a[field])))errors.push('unbound_link_site');
 }
 for(const [field,kind] of [['targetSite','link_target_site'],['sourceSite','link_source_site']])for(const v of values)if(v.kind===kind&&(v.value!==c.site.hostname||!c.attributes.some(a=>a.role==='url'&&a[field]===v.value)))errors.push('unbound_link_site_requirement');
 return errors;
}

export const searchR8SupportSlots=['attributes','searchSourceBookR9','searchResultScopeR9','searchResultPublisherR8','searchOutputPublisherR8','searchDocumentVersionR8','searchExcludeTypeR8','searchUnlocalizedR8','searchOrganicR8','searchExactOutputR8','searchMatchingR8','searchVisibleR8','searchSelectedTypeR8','searchExcludeSponsoredR10','searchDistinctR10','searchLanguageR10'];
