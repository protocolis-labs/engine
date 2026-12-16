// D-321a / D-323. Reading records contain source-owned values, never proposals.
import { typeNoun } from './pure/task-type-noun.mjs';
import { canonicalTaskJSON as json, normalizeTaskSite, normalizeTaskHostname } from './task-binding.mjs';
// DR-121 R2: seed the walk with the proposed contract's canonical type noun.
const seededTypeNoun = binding => {
  const type = binding?.contract?.population?.type;
  return typeof type === 'string' && type && typeNoun({op:'canonical', noun:type}).singular !== null ? type : undefined;
};

import { grammar as G, frozenFinalizeConstituents, frozenReadPrefixes, frozenLex, frozenReadRule } from './task-done-grammar/harness.mjs';
import { normalizeTDG, quotePair } from './task-done-grammar/normalization-r6.mjs';
import { projectTaskConstituentResult } from './task-contract-verifier.mjs';
import { projectResult } from './task-done-grammar/r11-source-projection.mjs';
import { resolveCalendarR3 } from './task-done-grammar/calendar-slots-r3.mjs';
import { resolveCalendarR8, finishCalendarR8 } from './task-done-grammar/calendar-slots-r8.mjs';
import { resolveEntityR8, finishEntityR8 } from './task-done-grammar/entity-slots-r8.mjs';
import { applySearchR8Requirements, searchR8SupportSlots } from './task-done-grammar/search-slots-r8.mjs';

const clone = structuredClone;
const unique = rows => [...new Map(rows.map(row => [json([row.path, row.value, row.span ?? null]), row])).values()];
const present = value => value !== null && value !== undefined;
const word = c => /[\p{L}\p{M}\p{N}_]/u.test(c ?? '');
const intersects = (a, b) => a[0] < b[1] && b[0] < a[1];
const contains = (a, b) => a[0] <= b[0] && a[1] >= b[1];

/** The comparison leaves are atomic values; mirrors and provenance are absent. */
export function contractLeaves(contract, {includeRequirements = false} = {}) {
  if (!contract || typeof contract !== 'object') return [];
  const out = [], add = (path, value) => { if (present(value)) out.push({ path: `contract.${path}`, value: clone(value) }); };
  for (const key of ['query', 'section', 'type', 'location', 'window']) add(`population.${key}`, contract.population?.[key]);
  if (includeRequirements && contract.population?.filters?.length) add('population.filters', contract.population.filters);
  add('entity.name', contract.entity?.name);
  for (const [key, value] of Object.entries(contract.entity?.disambiguators ?? {})) add(`entity.disambiguators.${key}`, value);
  for (const key of ['selection', 'order', 'method', 'answerPolicy', ...(includeRequirements ? ['selectionSemantics'] : [])]) add(key, contract[key]);
  add('site.hostname', contract.site?.hostname);
  // §A.3 comparison atoms are a closed list. Draft-only requirement records
  // remain strict gate evidence through the explicit opt-in, not extra atoms
  // in the public constituent-projection law.
  for (const key of ['attributes', 'sourcePages', 'sourceAuthorities', ...(includeRequirements
    ? ['searchRequirements', 'publicListings', 'calendarConstraints', 'entityPredicates', 'attributeQualifiers', 'formFields'] : [])]) {
    for (const value of contract[key] ?? []) add(key, value);
  }
  return unique(out);
}

const slotForPath = path => ({
  'contract.population.query': ['query'], 'contract.population.type': ['type', 'outputMember', 'calendarKindR8'],
  'contract.population.section': ['section'], 'contract.population.location': ['location', 'calendarKindR8', 'calendarGeographyR10'],
  'contract.population.window': ['window', 'calendarWindowR8', 'calendarDuration', 'calendarNextR3', 'upcoming'],
  'contract.entity.name': ['entityName', 'entityReferenceR8'],
  'contract.selection': ['selection', 'positionEndR3', 'entityName'],
  'contract.attributes': ['attributes', 'calendarAttributesR8', 'outputMember'],
  'contract.site.hostname': ['siteMention', 'methodBrand'], 'contract.method': ['method', 'methodBrand'],
  'contract.sourcePages': ['sourcePage', 'searchPublisherR6'], 'contract.sourceAuthorities': ['sourcePage', 'officialSearchOwnerR7'],
  'contract.answerPolicy': ['answerPolicy', 'shortfallN'],
}[path] ?? (path.startsWith('contract.entity.disambiguators.')
  ? [({city:'entityCity', street:'entityStreet'})[path.split('.').at(-1)] ?? path.split('.').at(-1)] : []));

function normalizedClaims(claims, view) {
  // Verifier state claims use semantic coordinates. Grammar sidecars are
  // source-projected; invert their original spans only at this boundary.
  const inverse = span => {
    if (!span) return null;
    let a, b;
    for (let i = 0; i < view.text.length; i++) {
      const raw = view.rawSpan(i, i + 1);
      if (raw[0] === span[0] && a === undefined) a = i;
      if (raw[1] === span[1]) b = i + 1;
    }
    return a !== undefined && b > a ? [a, b] : null;
  };
  return claims.flatMap(c => {
    const span = Number.isInteger(c.a) && Number.isInteger(c.b) ? [c.a, c.b] : inverse(c.sourceUTF16Span);
    if (!span) return [];
    const slots = c.slots ?? (c.slot ? [c.slot] : []);
    const slotSpans = (c.slotSpans ?? []).flatMap(s => {
      const p = Number.isInteger(s.a) ? [s.a, s.b] : inverse(s.sourceUTF16Span);
      return p ? [{slot:s.slot, a:p[0], b:p[1]}] : [];
    });
    if (!slotSpans.length) for (const slot of slots) slotSpans.push({slot, a:span[0], b:span[1]});
    return [{ ...c, a:span[0], b:span[1], slots, slotSpans }];
  });
}

function project(contract, data, claims, view, binding, {complete = false} = {}) {
  const sidecar = { claims: claims.map(c => ({ rule:c.rule, slot:c.slot ?? null, slots:c.slots ?? [], via:c.via ?? [],
    clause:view.text.slice(c.a, c.b), sourceUTF16Span:[c.a, c.b],
    slotSpans:(c.slotSpans ?? []).map(s => ({slot:s.slot, sourceUTF16Span:[s.a, s.b]})) })), ...(data.query ?? {}) };
  const result = {admitted:true, outcome:'contract', contract, partialObligations:[], reasons:[], sidecar};
  // Only terminally finalized contracts carry the complete mirror/page
  // inventory checked by native projection. Keep the existing explicit-atom
  // fallback for incomplete paths; it cannot create a native admission.
  return complete ? projectTaskConstituentResult(result, view, binding) : projectResult(result, view, G);
}

// The frozen finish() maps these contextual roles after resolving the merged
// constituent state. Keep the atomic qualifier object, never just its role.
function contextualAttributes(attributes, data, {strict = false} = {}) {
  return attributes.map(a => {
    const {forTypes, ...value} = a;
    if (!strict && forTypes && !forTypes.includes(data.type)) return null;
    if (value.role === 'date_by_population_role') return {role:data.window?.role ??
      (/(?:article|paper|story|news|news item|news release|publication|report)$/u.test(data.type ?? '')
        ? 'publication' : data.mode === 'search' ? 'displayed_date' : 'event')};
    if (value.role === 'price') return {role:'price', currency:null, basis:null};
    if (value.role === 'rating') return {role:'rating', scale:'preserve_page_scale'};
    return value;
  }).filter(Boolean);
}

const immutableRecords = new WeakSet(), projectionCache = new WeakMap();
function immutableRecord(value, ancestors = new WeakSet()) {
  if (!value || typeof value !== 'object') return true;
  if (immutableRecords.has(value)) return true;
  const prototype = Object.getPrototypeOf(value);
  if (!Object.isFrozen(value) || ![Object.prototype, Array.prototype, null].includes(prototype)
      || ancestors.has(value)) return false;
  ancestors.add(value);
  const immutable = Object.values(Object.getOwnPropertyDescriptors(value)).every(descriptor =>
    Object.hasOwn(descriptor, 'value') && immutableRecord(descriptor.value, ancestors));
  ancestors.delete(value);
  if (immutable) immutableRecords.add(value);
  return immutable;
}

// These are released semantic markers, not a new text recognizer. Their
// enclosing production owns the qualification even when it has no slot span.
const entityAttributeMarkers = new Set(['entityVisitorAddressR8','entityVisitorScopeR10',
  'entityContactPurposeR8','entityHourDayR8','entityAddressComponentsR9']);
const entityPublicationMarkers = new Set(['entityPublicationR8','entityPublicationQuestionR8',
  'entityPublishedSourceR8','sourcePageRelationR7']);
const hasMarker = (data, markers) => [...markers].some(key => present(data?.[key]));
const claimData = claim => claim.data ?? {};
export class PartialEntityResolutionError extends Error {
  constructor(error, span, source, requirement = null) {
    super(error.message); this.name = 'PartialEntityResolutionError';
    this.detail = error.message; this.span = Object.freeze([...span]); this.source = source;
    this.resolverError = Object.freeze({name:error.name, message:error.message});
    this.requirement = requirement && Object.freeze({...requirement});
  }
}
export class PartialSearchResolutionError extends Error {
  constructor(error, span, source, requirement = null) {
    super(error.message); this.name = 'PartialSearchResolutionError';
    this.detail = error.message; this.span = Object.freeze([...span]); this.source = source;
    this.resolverError = Object.freeze({name:error.name, message:error.message});
    this.requirement = requirement && Object.freeze({...requirement});
  }
}
// Only typed reader fields trigger these emitters. This is a semantic bridge,
// not a text recognizer, and it never borrows completion fields from a proposal.
const calendarRequirementMarkers = new Set(['calendarNamedLocationRelationR10','calendarGeographyR10',
  'calendarAudienceR10','calendarBranchR9','calendarTeamR8','calendarTeamScopeR8','calendarAccessR8']);
const entityRequirementMarkers = new Set(['entityAnaphorBindingR9','entityQualifierR8','entityNamedRelationR10',
  'entityNearR10','entityExclusionsR8','entityDirectPhoneR8']);
const hasCalendarRequirements = data => hasMarker(data,calendarRequirementMarkers)
  || ['namedLocation','alternatives','advertised'].some(key=>present(data.calendarKindR8?.[key]))
  || data.selection?.kind==='UPTO';
const hasEntityRequirements = (data,attributes=[]) => hasMarker(data,entityRequirementMarkers)
  || present(data.entityReferenceR8?.reference) || attributes.some(a=>a.officialAuthority||a.addressSelection);
export class PartialRequirementResolutionError extends Error {
  constructor(error, span, source, path, requirement = null) {
    super(error.message); this.name = 'PartialRequirementResolutionError';
    this.detail = error.message; this.span = Object.freeze([...span]); this.source = source; this.path = path;
    this.resolverError = Object.freeze({name:error.name,message:error.message});
    this.requirement = requirement && Object.freeze(clone(requirement));
  }
}
const partialSpan = (claims,view,binding) => claims.length
  ? view.rawSpan(Math.min(...claims.map(c=>c.a)),Math.max(...claims.map(c=>c.b))) : [0,binding.text.length];
function promotedFailure(error,path,requirement,claims,view,binding,source) {
  return new PartialRequirementResolutionError(error,partialSpan(claims,view,binding),source,path,requirement);
}
function applyPartialPromotedRequirements(data,contract,claims,view,binding,source,site) {
  // The frozen finishers append schema/provenance and inspect selection.kind.
  // Empty internal containers represent absent fields, never a selected kind,
  // ordering default or returned leaf. Only named emitted fields are copied out.
  const emitted={...clone(contract),source:[],selection:clone(contract.selection??{})};
  const add=(kind,fields)=>emitted.obligations.push({kind,...clone(fields)});
  const copyFields=fields=>{for(const field of fields)if(present(emitted[field]))contract[field]=clone(emitted[field]);};
  if(hasCalendarRequirements(data)){
    const requirement=Object.fromEntries([...calendarRequirementMarkers,'calendarKindR8','selection']
      .filter(key=>present(data[key])).map(key=>[key,clone(data[key])]));
    try {
      if(data.mode!=='calendar')throw Error('unbound_partial_calendar_context');
      if(data.selection?.kind==='UPTO'){
        // A missing order is not the completed compiler's displayed-order default.
        if(data.displayedOrderR8)emitted.order={kind:'site_displayed',proofText:"the site's displayed order"};
        else if((data.calendarChronologicalR3||data.calendarNextR3)&&contract.population.window)
          emitted.order={kind:'chronological',role:'event',direction:'ascending',basis:'start_date'};
        else throw Error('unbound_partial_calendar_capacity_order');
      }
      finishCalendarR8(data,emitted,site,add);
      copyFields(['calendarConstraints','selectionSemantics']);
      if(data.selection?.kind==='UPTO')contract.order=clone(emitted.order);
    }catch(error){throw promotedFailure(error,'contract.calendarConstraints',requirement,claims,view,binding,source);}
  }
  const attributes=contract.attributes;
  const sourceRequirement=Boolean(data.sourcePage||data.officialSearchR7||data.publicSearchR5||data.publicPopulationR5
    ||data.publicAttributePurposeR6||attributes.some(a=>a.publicListing||a.scope==='public'||a.selectionBasis||a.scheduleBasis));
  if(sourceRequirement){
    const requirement={...(data.sourcePage?{sourcePage:clone(data.sourcePage)}:{}),
      ...Object.fromEntries(['officialSearchR7','officialSearchOwnerR7','publicSearchR5','publicPopulationR5','publicAttributePurposeR6']
        .filter(key=>present(data[key])).map(key=>[key,clone(data[key])])),attributes:clone(attributes)};
    let path='contract.sourcePages';
    try {
      // finish()'s site-mention guard is a terminal completeness check: an
      // incomplete path may leave the mention in its unread remainder. As for
      // the partial sourcePages leaf itself, it is not applied here (tier-2 r15
      // entity-partial fixtures); the page keeps the reader's own owner.
      if(data.sourcePage?.owner?.kind==='selected_entity'&&!contract.entity)throw Error('unbound_source_page_entity');
      // Exact source/public mappings from frozen finish(); there is no exported
      // standalone finisher for these released requirements.
      path='contract.publicListings';
      const targets=[];
      if(data.publicAttributePurposeR6&&!attributes.length)throw Error('unbound_partial_public_attribute');
      if(data.sourcePage?.publicListing)targets.push({target:'source_page',sourcePageKind:data.sourcePage.kind});
      if(data.publicSearchR5)targets.push({target:'search'});
      if(data.publicPopulationR5)targets.push({target:'population'});
      if(data.publicAttributePurposeR6)for(const a of attributes)targets.push({target:'attribute',role:a.role});
      for(const a of attributes)if(a.publicListing||a.scope==='public')targets.push({target:'attribute',role:a.role});
      if(targets.length)emitted.publicListings=[...new Map(targets.map(x=>[json(x),x])).values()].map(x=>({...x,site:clone(site),witness:{kind:'public_listing',required:true,structured:true}}));
      path='contract.sourceAuthorities';
      const authorities=[];
      if(data.sourcePage?.officialAuthority){
        if(contract.entity&&attributes.length===1&&attributes[0].role==='phone'&&!attributes[0].purpose&&!attributes[0].publicListing&&!attributes[0].scope)throw Error('unsupported_unqualified_phone_authority');
        authorities.push({target:'source_page',sourcePageKind:data.sourcePage.kind,owner:clone(data.sourcePage.owner)});
      }
      if(data.officialSearchR7){
        if(data.mode!=='search'||contract.method!=='prescribed_search'||!data.siteMention)throw Error('unbound_official_search');
        authorities.push({target:'search',owner:clone(data.officialSearchOwnerR7??(data.searchPublisherR6?{kind:'named_publisher',name:data.searchPublisherR6}:{kind:'bound_site'}))});
      }
      if(authorities.length)emitted.sourceAuthorities=authorities.map(x=>({...x,site:clone(site),witness:{kind:'publisher_authority',required:true,structured:true}}));
      path='contract.attributeQualifiers';
      const qualifiers=[];
      for(const a of attributes){
        if((a.selectionBasis||a.scheduleBasis)&&!data.sourcePage)throw Error('qualified_attribute_requires_source_page');
        if(a.purpose==='main'&&data.sourcePageRelationR7!=='published_on')throw Error('bare_main_requires_explicit_publication');
        if(a.selectionBasis){
          if(a.role!=='phone'||a.selectionBasis!=='main'||!/^main(?: (?:public(?: visitor| customer (?:enquiries|inquiries))?|visitor|general information|university switchboard|visitor information|contact|switchboard|restaurant|hospital|office))?$/u.test(a.purpose??''))throw Error('unsupported_contact_selector');
          qualifiers.push({role:a.role,qualifier:'selection_basis',value:a.selectionBasis,site:clone(site),sourcePageKind:data.sourcePage.kind,witness:{kind:'main_contact_selection',required:true,structured:true}});
        }
        if(a.scheduleBasis){
          if(a.role!=='hours'||a.scheduleBasis!=='usual'||!a.day||!a.regular)throw Error('unsupported_schedule_basis');
          qualifiers.push({role:a.role,qualifier:'schedule_basis',value:a.scheduleBasis,site:clone(site),sourcePageKind:data.sourcePage.kind,witness:{kind:'usual_schedule',required:true,structured:true}});
        }
      }
      if(qualifiers.length)emitted.attributeQualifiers=qualifiers;
      copyFields(['publicListings','sourceAuthorities','attributeQualifiers']);
    }catch(error){throw promotedFailure(error,path,requirement,claims,view,binding,source);}
  }
  if(hasEntityRequirements(data,attributes)){
    const requirement={...Object.fromEntries([...entityRequirementMarkers,'entityReferenceR8']
      .filter(key=>present(data[key])).map(key=>[key,clone(data[key])])),attributes:clone(attributes)};
    try {
      if(data.mode!=='entity'||!contract.entity)throw Error('unbound_partial_entity_requirement');
      if(data.entityDirectPhoneR8&&!attributes.some(a=>a.role==='phone'))throw Error('unbound_partial_direct_contact');
      finishEntityR8(data,emitted,site,add);
      copyFields(['entityPredicates']);
      // These disambiguators are explicit resolved reader data, not defaults.
      contract.entity=clone(emitted.entity);
    }catch(error){throw promotedFailure(error,'contract.entityPredicates',requirement,claims,view,binding,source);}
  }
}
function applyPartialSearchRequirements(data, contract, claims, view, binding, source, site) {
  const markers = Object.fromEntries(searchR8SupportSlots.filter(key => key !== 'attributes' && present(data[key]))
    .map(key => [key, clone(data[key])]));
  const typedLinks = contract.attributes.filter(a => ['targetType','targetSite','sourceSite','unresolvedLinkRelation'].some(key => present(a[key])));
  const namedPublisher = Boolean(data.searchPublisherR6);
  if (!Object.keys(markers).length && !typedLinks.length && !namedPublisher) return;
  const span = claims.length ? view.rawSpan(Math.min(...claims.map(c=>c.a)), Math.max(...claims.map(c=>c.b))) : [0,binding.text.length];
  const requirement = {...markers, ...(typedLinks.length ? {attributes:clone(typedLinks)} : {}),
    ...(namedPublisher ? {searchPublisherR6:clone(data.searchPublisherR6)} : {})};
  try {
    if (!Object.keys(markers).length && !typedLinks.length) {
      // Publisher-only instruments need no output population to preserve their
      // source. The frozen emitter still rejects an untyped named relation.
      applySearchR8Requirements(data, contract, site, () => {});
      return;
    }
    // These are explicit resolved reader fields. A proposal, query guess, or
    // invented terminal default must never supply missing search context.
    if (data.mode !== 'search' || data.method !== 'prescribed_search' || !present(contract.population.type)) throw new Error('unbound_partial_search_context');
    const semantic = {...contract, family:'F-A'};
    applySearchR8Requirements(data, semantic, site, (kind, fields) => semantic.obligations.push({kind,...clone(fields)}));
    if (semantic.searchRequirements) contract.searchRequirements = semantic.searchRequirements;
  } catch (error) {
    throw new PartialSearchResolutionError(error, span, source, requirement);
  }
}
// Frozen finish() turns an explicit named-search marker into a source page.
// Preserve its mode/conflicting-page guards without supplying any missing mode,
// publisher, site mention, query, method or population from the proposal.
function resolvePartialNamedSearchSource(data, claims, view, binding, source) {
  if (!data.searchPublisherR6) return;
  const span = claims.length ? view.rawSpan(Math.min(...claims.map(c=>c.a)),Math.max(...claims.map(c=>c.b))) : [0,binding.text.length];
  try {
    if (data.mode !== 'search' || data.sourcePage) throw new Error('conflicting_search_source_page');
    data.sourcePage = {kind:'search',owner:{kind:'named_publisher',name:data.searchPublisherR6},publicListing:false};
  } catch (error) {
    throw new PartialSearchResolutionError(error,span,source,{searchPublisherR6:clone(data.searchPublisherR6),
      ...(data.sourcePage ? {sourcePage:clone(data.sourcePage)} : {})});
  }
}
function resolvePartialEntity(data, claims, view, binding, source) {
  const span = claims.length ? view.rawSpan(Math.min(...claims.map(c=>c.a)), Math.max(...claims.map(c=>c.b))) : [0,binding.text.length];
  let d;
  try { d = resolveEntityR8(clone(data), normalizeTaskSite(binding.site)); }
  catch (error) { throw new PartialEntityResolutionError(error, span, source); }
  // A relation flag without a page is an unresolved source requirement. Only
  // resolveEntityR8 may create a page from a released publication production.
  if (d.sourcePageRelationR7 && !d.sourcePage) {
    const error = new PartialEntityResolutionError(new Error('unbound_publication_source'), span, source,
      {sourcePageRelationR7:d.sourcePageRelationR7});
    error.resolverError = null;
    throw error;
  }
  return d;
}

/** Project one merged, consistency-checked path in its full reader context. */
export function partialLeaves(data, claims, view, {binding, source = 'R5', contextData, contextClaims, includeRequirements = false} = {}) {
  if (!data || !view || !binding) return [];
  // Replay visits each constituent in the same deeply frozen derivation. The
  // expensive merged projection is shared only inside this semantic view.
  // Binding values are snapshotted because host binding objects may be mutable;
  // returned leaves never share references with a cached result.
  let memo, signature;
  const originalClaims = claims;
  if (!contextData && Array.isArray(claims) && immutableRecord(data) && immutableRecord(claims)) {
    if (!projectionCache.has(view)) projectionCache.set(view, new WeakMap());
    memo = projectionCache.get(view);
    signature = json([binding.text, binding.site, binding.anchor ?? null, source, includeRequirements]);
    const previous = memo.get(data);
    if (previous?.claims === claims && previous.signature === signature) return clone(previous.rows);
  }
  const finish = rows => {
    if (memo) memo.set(data, {claims:originalClaims, signature, rows:clone(rows)});
    return rows;
  };
  claims = normalizedClaims(claims ?? [], view);
  if (contextData) {
    // Context is explicit and shared. The constituent's own data is still the
    // actual reader output, not a copy of the finished contract or merged state.
    const complete = partialLeaves(contextData, contextClaims ?? [], view, {binding, source, includeRequirements});
    const roles = new Set(contextualAttributes([...(data.attributes ?? []), ...(data.calendarAttributesR8 ?? [])], contextData).map(a => a.role));
    if (data.outputMember?.kind === 'title') roles.add('title');
    if (data.entityIncludePostalCode || data.entityOnlyAddressLikeR3) roles.add('address');
    if (data.entityRetainCountryCode || data.entityAttributePurpose) roles.add('phone');
    if (hasMarker(data, entityAttributeMarkers)) for (const a of resolvePartialEntity(contextData, normalizedClaims(contextClaims ?? [],view), view,binding,source).attributes ?? []) roles.add(a.role);
    const owns = row => {
      const field = row.path.replace('contract.','');
      if (field === 'attributes') return roles.has(row.value.role);
      if (field === 'population.query') return !!data.query;
      if (field === 'population.type') return present(data.type) || data.outputMember?.kind === 'type' || !!data.calendarKindR8;
      if (field === 'population.section') return present(data.section);
      if (field === 'population.location') return present(data.location) || !!data.calendarKindR8?.location || !!data.calendarGeographyR10;
      if (field === 'population.window') return ['window','calendarWindowR8','calendarDuration','calendarNextR3','upcoming','nextCalendar','weekendCalendar'].some(k => present(data[k]));
      if (field === 'entity.name') return !!(data.entityName || data.entityReferenceR8);
      if (field.startsWith('entity.disambiguators.')) {
        const key = field.split('.').at(-1), names = {
          city:['entityCity','entityLocationR8'], street:['entityStreet','entityStreetR8'],
          organization:['organization'], branch:['entityQualifierR8'], venue:['entityVenueR8'], location:['entityLocationR8'], locality:['entityLocalityR10'], state:['state'],
        }[key] ?? [key];
        return names.some(k => present(data[k])) || (data.attributes ?? []).some(a => present(a[key]));
      }
      if (field === 'site.hostname') return !!(data.siteMention || data.methodBrand);
      if (field === 'selection') return !!data.selection || present(data.positionEndR3);
      if (field === 'method') return present(data.method) || present(data.methodBrand);
      if (field === 'order') return !!(data.calendarNextR3 || data.calendarChronologicalR3 || includeRequirements&&data.displayedOrderR8);
      if (field === 'answerPolicy') return !!data.answerPolicy;
      if (field === 'sourcePages') return !!(data.sourcePage || data.searchPublisherR6) || hasMarker(data,entityPublicationMarkers);
      if (field === 'sourceAuthorities') return !!(data.sourcePage?.officialAuthority || data.officialSearchR7);
      if(includeRequirements&&field==='calendarConstraints'){
        const keys={named_location:['calendarNamedLocationRelationR10','location','section'],geography:['calendarGeographyR10'],
          audience:['calendarAudienceR10'],branch:['calendarBranchR9'],team:['calendarTeamR8'],team_scope:['calendarTeamScopeR8'],public_access:['calendarAccessR8']}[row.value.predicate]??[];
        return keys.some(key=>present(data[key]))||Boolean(data.calendarKindR8&&({named_location:'namedLocation',type_any_of:'alternatives',publicly_advertised:'advertised'})[row.value.predicate]
          &&present(data.calendarKindR8[({named_location:'namedLocation',type_any_of:'alternatives',publicly_advertised:'advertised'})[row.value.predicate]]));
      }
      if(includeRequirements&&field==='selectionSemantics')return data.selection?.kind==='UPTO';
      if(includeRequirements&&field==='publicListings'){
        if(row.value.target==='source_page')return !!data.sourcePage?.publicListing;
        if(row.value.target==='search')return !!data.publicSearchR5;
        if(row.value.target==='population')return !!(data.publicPopulationR5||data.calendarKindR8?.publicListing||data.calendarKindR8?.type?.startsWith('public '));
        return row.value.target==='attribute'&&(!!data.publicAttributePurposeR6||(data.attributes??[]).some(a=>a.role===row.value.role&&(a.publicListing||a.scope==='public')));
      }
      if(includeRequirements&&field==='attributeQualifiers')return (data.attributes??[]).some(a=>a.role===row.value.role
        &&(row.value.qualifier==='selection_basis'?a.selectionBasis:row.value.qualifier==='schedule_basis'?a.scheduleBasis:null)===row.value.value);
      if(includeRequirements&&field==='entityPredicates'){
        const keys={reference:['entityReferenceR8'],anaphor_binding:['entityAnaphorR8','entityAnaphorBindingR9'],branch:['entityQualifierR8','entityNamedRelationR10','entityName'],
          geography:['entityNearR10'],exclusions:['entityExclusionsR8'],direct_contact:['entityDirectPhoneR8']}[row.value.kind]??[];
        if(keys.some(key=>present(data[key])))return true;
        return (data.attributes??[]).some(a=>a.role===row.value.value?.role
          &&(row.value.kind==='attribute_authority'?a.officialAuthority:row.value.kind==='attribute_selection'?a.addressSelection:null));
      }
      // Extension records are compiler results; their owning constituent key
      // must be explicit. Any implied material is separately labelled below.
      return present(data[field]);
    };
    const span = claims.length ? view.rawSpan(Math.min(...claims.map(c => c.a)), Math.max(...claims.map(c => c.b))) : [0,binding.text.length];
    return complete.filter(owns).map(row => ({...row, span, source}));
  }
  const context = {site:normalizeTaskSite(binding.site), anchor:binding.anchor, typeNoun:seededTypeNoun(binding)};
  const attach = rows => rows.map(row => {
    const slots = slotForPath(row.path), owners = claims.flatMap(c => [
      ...(c.slotSpans ?? []).filter(s => slots.includes(s.slot)),
      ...((row.path === 'contract.attributes' && hasMarker(claimData(c),entityAttributeMarkers)
        || row.path === 'contract.sourcePages' && hasMarker(claimData(c),entityPublicationMarkers)) ? [c] : [])]);
    const spans = owners.length ? owners : claims;
    const span = spans.length ? view.rawSpan(Math.min(...spans.map(s => s.a)), Math.max(...spans.map(s => s.b))) : [0, binding.text.length];
    return {...row, span, source};
  });
  // This route gives complete derivations their exact compiler projection,
  // including implied ALL/ENTITY, answer defaults and calendar ordering.
  const finalized = frozenFinalizeConstituents(data, claims, view.text, context, G);
  if (finalized.chosen) {
    const result = project(finalized.chosen.contract, finalized.chosen.data, claims, view, binding, {complete:true});
    if (result.admitted) return finish(attach(contractLeaves(result.contract, {includeRequirements})));
  }
  // Incomplete paths are not forced through terminal completeness guards.
  // They carry only explicit fields; defaults belong to completed derivations.
  let d = clone(data);
  try { d = resolveCalendarR8(resolveCalendarR3(d, context, G), G); }
  catch (error) {
    if(includeRequirements&&hasCalendarRequirements(data))throw promotedFailure(error,'contract.calendarConstraints',
      Object.fromEntries([...calendarRequirementMarkers,'calendarKindR8','selection'].filter(key=>present(data[key])).map(key=>[key,clone(data[key])])),claims,view,binding,source);
    /* Historical base projection retains pre-resolution explicit slots. */
  }
  d = resolvePartialEntity(d, claims, view, binding, source);
  const c = {population:{}, attributes:[], obligations:[]};
  for (const key of ['type', 'section', 'location', 'window']) if (present(d[key])) c.population[key] = clone(d[key]);
  if (d.query) c.population.query = d.query.want;
  if (!c.population.type && d.outputMember?.kind === 'type') c.population.type = d.outputMember.value;
  if (d.siteMention) c.site = {hostname:d.siteMention};
  if (d.entityName) c.entity = {name:d.entityName, disambiguators:Object.fromEntries(
    [['city', d.entityCity], ['street', d.entityStreet], ['organization', d.organization]].filter(([,value]) => present(value)))};
  if (d.selection) c.selection = clone(d.selection);
  else if (d.positionEndR3) c.selection = {kind:'FIRST', N:d.positionEndR3};
  if (d.method) c.method = d.method;
  if (d.answerPolicy) c.answerPolicy = {kind:d.answerPolicy, ...(d.shortfallN !== undefined ? {N:d.shortfallN} : {})};
  c.attributes = contextualAttributes(d.attributes ?? [], d);
  if (includeRequirements || d.searchPublisherR6) applyPartialSearchRequirements(d, c, claims, view, binding, source, context.site);
  resolvePartialNamedSearchSource(d, claims, view, binding, source);
  if (d.sourcePage) c.sourcePages = [{kind:d.sourcePage.kind, site:clone(context.site), scope:c.entity?'entity':'population',
    owner:clone(d.sourcePage.owner), ...(d.sourcePageRelationR7?{relation:d.sourcePageRelationR7}:{}),
    witness:{kind:'page_kind',required:true,structured:true}, ...(d.sourcePage.alternatives?{alternatives:clone(d.sourcePage.alternatives)}:{})}];
  if (c.population.window) {
    c.population.window.requiresFilterRoute = d.method === 'prescribed_search_filters';
    c.population.window.selectionInvariantRequired = c.population.window.readings.length > 1 && ['FIRST','ALL','PICK'].includes(d.selection?.kind ?? 'ALL');
  }
  if(includeRequirements)applyPartialPromotedRequirements(d,c,claims,view,binding,source,context.site);
  const result = project(c, d, claims, view, binding);
  if(!result.admitted&&includeRequirements&&['calendarConstraints','selectionSemantics','entityPredicates','publicListings','sourceAuthorities','attributeQualifiers'].some(field=>present(c[field]))){
    const error=promotedFailure(new Error(result.reasons?.[0]?.code??'promoted_source_projection_failed'),'contract',
      Object.fromEntries(['calendarConstraints','selectionSemantics','entityPredicates','publicListings','sourceAuthorities','attributeQualifiers'].filter(field=>present(c[field])).map(field=>[field,clone(c[field])])),claims,view,binding,source);
    error.resolverError=null;error.projectionError=Object.freeze(clone(result.reasons?.[0]??{code:error.detail}));throw error;
  }
  if (!result.admitted && (c.searchRequirements?.length || d.searchPublisherR6)) {
    const span = claims.length ? view.rawSpan(Math.min(...claims.map(c=>c.a)),Math.max(...claims.map(c=>c.b))) : [0,binding.text.length];
    const error = new PartialSearchResolutionError(new Error(result.reasons?.[0]?.code ?? 'search_source_projection_failed'),span,source,
      {...(c.searchRequirements?.length ? {searchRequirements:clone(c.searchRequirements)} : {}),
        ...(d.searchPublisherR6 ? {searchPublisherR6:clone(d.searchPublisherR6),sourcePages:clone(c.sourcePages)} : {})});
    error.resolverError = null; error.projectionError = Object.freeze(clone(result.reasons?.[0] ?? {code:error.detail}));
    throw error;
  }
  if (!result.admitted && (d.entityName || d.entityReferenceR8 || hasMarker(d,entityAttributeMarkers) || hasMarker(d,entityPublicationMarkers))) {
    const span = claims.length ? view.rawSpan(Math.min(...claims.map(c=>c.a)),Math.max(...claims.map(c=>c.b))) : [0,binding.text.length];
    const error = new PartialEntityResolutionError(new Error(result.reasons?.[0]?.code ?? 'entity_source_projection_failed'),span,source);
    error.resolverError = null; error.projectionError = Object.freeze(clone(result.reasons?.[0] ?? {code:error.detail}));
    throw error;
  }
  return finish(result.admitted ? attach(contractLeaves(result.contract, {includeRequirements})) : []);
}

/** Compiler defaults have an explicit record, never a fabricated constituent. */
export function impliedLeaves(data, claims, view, {binding, ownedLeaves = [], source = 'R5'} = {}) {
  const owned = new Set(ownedLeaves.map(row => json([row.path,row.value])));
  return partialLeaves(data, claims, view, {binding,source})
    .filter(row => !owned.has(json([row.path,row.value])))
    .map(row => ({...row, implied:true, source}));
}

/** Option I compares atomic value sets across paths that read the same key. */
export function selectPartialReadings(maximalPaths, testOptions = {}) {
  const paths = maximalPaths.filter(p => p.maximal !== false && p.incomplete !== true);
  if (testOptions.option === 'S') return {option:'S', readings:unique(testOptions.explored ?? paths.flatMap(p => p.leaves ?? [])), undecided:[]};
  const groups = new Map();
  for (const path of paths) {
    const perPath = new Map();
    for (const leaf of path.leaves ?? []) {
      const key = leaf.path === 'contract.attributes' ? `${leaf.path}:${leaf.value.role}` : leaf.path;
      if (!perPath.has(key)) perPath.set(key, new Map());
      const values = perPath.get(key), id = json(leaf.value);
      if (!values.has(id)) values.set(id, []);
      values.get(id).push(leaf);
    }
    // Multiple atoms can coexist in one consistent path. Only another path's
    // different nonempty set makes this key undecided; order and duplicates do
    // not. A path with no member of the key does not enter the comparison.
    for (const [key, values] of perPath) {
      const signature = json([...values.keys()].sort());
      if (!groups.has(key)) groups.set(key, new Map());
      const variants = groups.get(key);
      if (!variants.has(signature)) variants.set(signature, []);
      variants.get(signature).push(...[...values.values()].flat());
    }
  }
  const readings = [], undecided = [];
  for (const variants of groups.values()) {
    const rows = [...variants.values()].flat();
    if (variants.size === 1) readings.push(...rows);
    else undecided.push({path:rows[0].path,
      values:[...new Map(rows.map(row => [json(row.value), clone(row.value)])).values()], spans:rows.map(row => row.span)});
  }
  return {option:'I', readings:unique(readings), undecided};
}

/** Grammar-prefix sidecars are committed R3 readings, not R5 alternatives. */
export function committedReadings(raw, binding, view) {
  if (!raw) return [];
  const data = raw.sidecar?.partialData ?? raw.sidecar?.failedCoreCandidate?.data;
  const out = data ? partialLeaves(data, raw.sidecar?.claims ?? [], view, {binding, source:'R3', includeRequirements:true}) : [];
  // A failed core can still commit an independent trailing frame. The frozen
  // compiler records its exact selected production and span even when it is
  // absent from partialData. Re-read only those committed productions on their
  // original spans; unrelated alternatives and unclaimed text gain no authority.
  if (raw.admitted !== true) {
    const context = {site:normalizeTaskSite(binding.site), anchor:binding.anchor, typeNoun:seededTypeNoun(binding)};
    // An isolated re-read has none of its prefix's search context. When the
    // committed prefix data already holds exactly this reading's search markers
    // and typed link attributes, the prefix projection above (made with that
    // context) is their authority; any other unresolved search stays a refusal.
    const linkKeys = ['targetType','targetSite','sourceSite','unresolvedLinkRelation'];
    const prefixHoldsSearch = d => !!data
      && searchR8SupportSlots.filter(key => key !== 'attributes' && present(d[key])).every(key => json(data[key]) === json(d[key]))
      && (d.attributes ?? []).filter(a => linkKeys.some(key => present(a[key])))
        .every(a => (data.attributes ?? []).some(b => json(b) === json(a)));
    for (const claim of normalizedClaims(raw.sidecar?.claims ?? [], view)) {
      for (const production of new Set(claim.via ?? [])) {
        const [rule, index] = production.split(':');
        if (!/^\d+$/u.test(index ?? '') || !G.rules?.[rule]?.[Number(index)]) continue;
        for (const reading of frozenReadRule(rule, view.text, claim.a, claim.b, context, G)) {
          if (reading.production !== production) continue;
          let rows;
          try { rows = partialLeaves(reading.data, [claim], view, {binding, source:'R3', includeRequirements:true}); }
          catch (error) {
            if (!(error instanceof PartialSearchResolutionError) || error.detail !== 'unbound_partial_search_context'
              || !prefixHoldsSearch(reading.data)) throw error;
            rows = partialLeaves(reading.data, [claim], view, {binding, source:'R3'});
          }
          out.push(...rows);
        }
      }
    }
  }
  const c = {population:{}, attributes:[], obligations:[]};
  for (const obligation of raw.partialObligations ?? []) {
    const {kind, source, ...value} = obligation;
    const field = {QUERY:'query', SECTION:'section', TYPE:'type', LOCATION:'location'}[kind];
    if (field) c.population[field] = value.want;
    else if (kind === 'ORIGIN') c.site = value.site;
    else if (kind === 'ENTITY') c.entity = value;
    else if (kind === 'WINDOW') c.population.window = value;
    else if (kind === 'ATTR') c.attributes.push(value);
    else if (['FIRST','ALL','ATLEAST','ANY','UPTO','ENTITY'].includes(kind)) c.selection = {kind, ...value};
    else if (kind === 'ANSWER_POLICY') c.answerPolicy = value.policy;
    else if (kind === 'ORDER') c.order = value.order;
    else if (kind === 'SOURCE_PAGE') (c.sourcePages ??= []).push(value.page);
    else if (kind === 'SOURCE_AUTHORITY') (c.sourceAuthorities ??= []).push(value);
    else if (kind === 'SEARCH_REQUIREMENT') (c.searchRequirements ??= []).push(value.requirement);
    else if (kind === 'PUBLIC_LISTING') (c.publicListings ??= []).push(value);
    else if (kind === 'CALENDAR_CONSTRAINT') (c.calendarConstraints ??= []).push(value);
    else if (kind === 'ENTITY_PREDICATE') (c.entityPredicates ??= []).push(value.predicate);
    else if (kind === 'ATTRIBUTE_QUALIFIER') (c.attributeQualifiers ??= []).push(value);
    else if (kind === 'DATEFIELD') (c.formFields ??= []).push(value);
    else if (kind === 'SELECTION_SEMANTICS') c.selectionSemantics = value.semantics;
  }
  out.push(...contractLeaves(c, {includeRequirements:true}).map(row => ({...row, source:'R3', span:[0,binding.text.length]})));
  return unique(out);
}

function opaqueValues(contract) {
  const rows = [], add = (path, value) => {if (typeof value === 'string' && value) rows.push({path, value});};
  for (const key of ['query','section','location']) add(`contract.population.${key}`, contract.population?.[key]);
  add('contract.entity.name', contract.entity?.name);
  for (const [key, value] of Object.entries(contract.entity?.disambiguators ?? {})) add(`contract.entity.disambiguators.${key}`, value);
  const owner = (value, path) => {
    if (!value || typeof value !== 'object') return;
    if (['named','named_publisher'].includes(value.kind)) add(`${path}.name`, value.name);
    for (const [key, child] of Object.entries(value)) if (child && typeof child === 'object') owner(child, `${path}.${key}`);
  };
  owner(contract.sourcePages, 'contract.sourcePages'); owner(contract.sourceAuthorities, 'contract.sourceAuthorities');
  // Promotion makes these opaque operands contract assertions at tier 2 as
  // well. Their closed semantic names never authorize inventing publisher,
  // book, team, geography or named-reference bytes absent from the task.
  for(const [i,requirement] of (contract.searchRequirements??[]).entries())
    if(['result_publisher','link_publisher','source_book','documentation_version'].includes(requirement.kind))
      add(`contract.searchRequirements.${i}.value`,requirement.value);
  const named=(value,path)=>{
    if(!value||typeof value!=='object')return;
    for(const [key,child] of Object.entries(value)){
      if(['name','parent'].includes(key))add(`${path}.${key}`,child);
      else if(child&&typeof child==='object')named(child,`${path}.${key}`);
    }
  };
  named(contract.calendarConstraints,'contract.calendarConstraints');
  named(contract.entityPredicates,'contract.entityPredicates');
  return rows;
}

/** R4 scans only released reader roots; original source controls opaque bytes. */
export function collectLexicalReadings(binding, contract, view) {
  const raw = binding.text, text = view.text;
  const result = {readings:[], quoted:[], numbers:[], windows:[], counts:[], anchors:[], refused:[], explored:[], undecided:[]};
  const refusal = (code, path, span, engineValue, proposalValue) => result.refused.push({code, path, span, engineValue, proposalValue});
  const record = (path, value, span, extra = {}) => ({path, value:clone(value), span, source:'R4', ...extra});
  const quoteSpans = [];
  let opening = null;
  for (let i = 0; i < text.length; i++) {
    if (!['"', "'"].includes(text[i]) || text[i] === "'" && word(text[i - 1]) && word(text[i + 1])) continue;
    if (opening === null) { opening = i; continue; }
    const full = view.rawSpan(opening, i + 1); quoteSpans.push(full);
    if (text[opening] !== text[i] || !quotePair(opening, i) || opening + 1 === i) {
      refusal('ambiguous_query_boundary', 'contract.population.query', full, raw.slice(...full), contract.population?.query ?? null);
    } else {
      const span = view.rawSpan(opening + 1, i), rawQuery = raw.slice(...span);
      const removedMark = G.quote_terminal.terminal_marks.includes(rawQuery.at(-1)) ? rawQuery.at(-1) : null;
      const value = removedMark ? rawQuery.slice(0, -1) : rawQuery;
      const q = {rawQuery, value, span, fullSpan:full, reading:removedMark ? 'QT-1' : 'Q-LITERAL', removedMark};
      result.quoted.push(q);
      const opaque = opaqueValues(contract).find(v => v.path !== 'contract.population.query' && v.value === value);
      result.readings.push(record(opaque?.path ?? 'contract.population.query', value, span));
    }
    opening = null;
  }
  if (opening !== null) refusal('ambiguous_query_boundary', 'contract.population.query', view.rawSpan(opening, text.length), raw.slice(view.rawSpan(opening, text.length)[0]), contract.population?.query ?? null);

  const authorities = [...text.matchAll(/\b(?:https?:\/\/)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:\/[a-z0-9_~%./?=&#-]*)?/gu)]
    .map(m => view.rawSpan(m.index, m.index + m[0].length));
  const context = {site:normalizeTaskSite(binding.site), anchor:binding.anchor, typeNoun:seededTypeNoun(binding)};
  const candidates = [];
  const rootNames = ['CALENDAR_LEGACY','constituentCalendarR3','CALENDAR_R8','PUBLICATION_WINDOW','COUNT_POSITION','POSITION_RANGE','ATTRIBUTE','KIND','SOURCE_PAGE','SITE','INSTRUMENT','entityFactR8','entityReadbackR8'];
  for (const token of frozenLex(text)) {
    const tokenSpan = view.rawSpan(token.a, token.b);
    if (quoteSpans.some(s => intersects(s, tokenSpan))) continue;
    for (const kind of rootNames) {
      if (!['SITE','INSTRUMENT'].includes(kind) && authorities.some(s => intersects(s, tokenSpan))) continue;
      for (const reading of frozenReadPrefixes(G.constituentRoots[kind], text, token.a, context, G)) {
      const end = Math.max(token.b, ...reading.claims.map(c => c.b));
      const span = view.rawSpan(token.a, end);
      if (quoteSpans.some(s => intersects(s, span))) continue;
      candidates.push({kind, data:reading.data, claims:reading.claims, span, a:token.a, b:end});
      }
    }
  }
  // The same authority check as verifyInView, independently of whether an
  // unknown verb prevented the sentence from forming a complete derivation.
  for (const candidate of candidates) for (const slot of candidate.claims.filter(s => ['siteMention','methodBrand'].includes(s.slot))) {
    const span = view.rawSpan(slot.a, slot.b), literal = raw.slice(...span);
    if (!/[.:/]/u.test(literal)) continue;
    const hostname = normalizeTaskHostname(literal);
    if (hostname !== context.site.hostname) refusal('site value mismatch', 'contract.site.hostname', span, hostname, context.site.hostname);
    else result.readings.push(record('contract.site.hostname', hostname, span));
  }
  // siteHostR3/site intentionally return null when the literal host differs
  // from context.site. Diagnose that refusal without admitting a new reading:
  // the frozen SITE/INSTRUMENT production must accept the same literal span
  // under its own host. Only the mismatch is retained, never the probe's data.
  const authorityErrors = new Set();
  for (const authoritySpan of authorities) {
    if (quoteSpans.some(span => intersects(span, authoritySpan))) continue;
    let hostname;
    try { hostname = normalizeTaskHostname(raw.slice(...authoritySpan)); } catch { continue; }
    if (hostname === context.site.hostname) continue;
    const authorityContext = {site:normalizeTaskSite(hostname), anchor:binding.anchor};
    for (const token of frozenLex(text)) {
      const tokenSpan = view.rawSpan(token.a, token.b);
      if (tokenSpan[0] > authoritySpan[0] || quoteSpans.some(span => intersects(span, tokenSpan))) continue;
      for (const kind of ['SITE','INSTRUMENT']) for (const candidate of frozenReadPrefixes(G.constituentRoots[kind], text, token.a, authorityContext, G)) {
        for (const slot of candidate.claims.filter(s => ['siteMention','methodBrand'].includes(s.slot))) {
          const span = view.rawSpan(slot.a, slot.b);
          if (!contains(span, authoritySpan) || quoteSpans.some(q => intersects(q,span))) continue;
          let actual;
          try { actual = normalizeTaskHostname(raw.slice(...span)); } catch { continue; }
          if (actual !== hostname) continue;
          const key = json([span,actual]);
          if (!authorityErrors.has(key)) {
            authorityErrors.add(key);
            refusal('site value mismatch', 'contract.site.hostname', span, actual, context.site.hostname);
          }
        }
      }
    }
  }
  const anchors = candidates.filter(c => c.data.anchorMention);
  for (const c of anchors) result.anchors.push({span:c.span, value:clone(c.data.anchorMention), valid:true});
  // Mismatches intentionally have no successful reader value. This recognizer
  // is refusal-only and uses the frozen month/number/zone lexicons.
  const zones = new Map();
  for (const zone of new Set(['UTC', binding.anchor?.zone, ...Object.keys(G.zone_aliases_v2 ?? {}), ...Object.keys(G.calendar_zone_aliases_r3 ?? {})].filter(Boolean))) {
    for (const alias of [zone, zone.split('/').at(-1).replaceAll('_',' '), ...(G.zone_aliases_v2?.[zone] ?? []), ...(G.calendar_zone_aliases_r3?.[zone] ?? [])]) zones.set(normalizeTDG(alias), zone);
  }
  for (const match of text.matchAll(/\btoday is (\d+|[a-z]+) ([a-z]+) (\d{4}) in ([^;,.!?—]+)(?=[;,.!?—]|$)/gu)) {
    const day = G.numbers[match[1]] ?? Number(match[1]), month = G.months[match[2]];
    const zoneText = match[4].trim();
    let zone = zones.get(zoneText);
    // An explicit IANA identifier uses the same platform validator as the
    // host binding. This is refusal-only; no new date reading is admitted.
    if (!zone && /^[a-z_]+(?:\/[a-z_+-]+)+$/u.test(zoneText)) {
      try { zone = new Intl.DateTimeFormat('en', {timeZone:zoneText}).resolvedOptions().timeZone; } catch { /* Unknown zone has no typed reading. */ }
    }
    if (!Number.isInteger(day) || !month || !zone) continue;
    const date = `${match[3]}-${String(month).padStart(2,'0')}-${String(day).padStart(2,'0')}`, span = view.rawSpan(match.index, match.index + match[0].trimEnd().length);
    const stated = {date, zone};
    if (date !== binding.anchor?.date || zone !== binding.anchor?.zone) refusal('anchor_mismatch', 'binding.anchor', span, stated, binding.anchor ?? null);
  }
  const validAnchorSpans = result.anchors.filter(a => a.valid).map(a => a.span);
  const opaqueSpans = [];
  for (const item of opaqueValues(contract)) {
    const found = [];
    for (let at = 0; (at = raw.indexOf(item.value, at)) >= 0; at += Math.max(1,item.value.length)) {
      const span = [at, at + item.value.length];
      if (word(raw[at - 1]) || word(raw[span[1]])) continue;
      if (quoteSpans.some(q => intersects(q, span) && !result.quoted.some(v => v.value === item.value && contains(v.span, span)))) continue;
      found.push(span);
    }
    if (item.path === 'contract.population.query' && result.quoted.some(q => q.value === item.value)) found.push(...result.quoted.filter(q => q.value === item.value).map(q => q.span));
    if (!found.length) refusal('value_not_in_sentence', item.path, [0,raw.length], null, item.value);
    else opaqueSpans.push(...found);
  }

  for (const token of frozenLex(text)) {
    const decimal = /^\d+$/u.test(token.text), number = decimal ? Number(token.text) : G.numbers[token.text];
    if (!decimal && !Number.isSafeInteger(number)) continue;
    const span = view.rawSpan(token.a, token.b);
    if ([...quoteSpans, ...authorities, ...validAnchorSpans].some(s => intersects(s, span))) continue;
    // Unsafe decimal magnitudes remain source evidence. Never round them to
    // a nearby IEEE-754 value, discard them, or serialize Infinity as null.
    const value = Number.isSafeInteger(number) ? number : raw.slice(...span);
    result.numbers.push({value, span, source:'R4', opaque:opaqueSpans.some(s => contains(s, span))});
  }
  // A proposed opaque value proves only its own literal occurrence. It cannot
  // erase an independently recognized count, date, or other lexical reading.
  // Genuine quoted literals were excluded before collecting candidates.
  const usable = candidates.filter(c => !validAnchorSpans.some(s => contains(s, c.span)));
  for (const c of usable) {
    let d = clone(c.data);
    try { d = resolveCalendarR8(resolveCalendarR3(d, context, G), G); } catch { /* Only a resolved value below is retained. */ }
    if (d.window) {
      const value = clone(d.window);
      value.requiresFilterRoute = false;
      value.selectionInvariantRequired = value.readings.length > 1;
      result.windows.push(record('contract.population.window', value, c.span));
    }
    const selection = d.selection ?? (d.positionEndR3 ? {kind:'FIRST', N:d.positionEndR3} : null);
    if (selection && ['COUNT_POSITION','POSITION_RANGE','CALENDAR_R8'].includes(c.kind)) result.counts.push(record('contract.selection', selection, c.span));
    if (d.sourcePage) result.readings.push(record('contract.sourcePages', d.sourcePage, c.span));
  }
  // A containing phrase owns a nested short prefix. Alternative reader values
  // at that same phrase stay explicit; they do not become independent demands.
  const maximal = rows => unique(rows.filter(row => !rows.some(other => contains(other.span, row.span) && json(other.span) !== json(row.span))));
  result.windows = maximal(result.windows);
  result.counts = maximal(result.counts).filter(count => !result.windows.some(window => contains(window.span, count.span)));
  const groups = new Map();
  for (const row of result.windows) {
    const key = json(row.span); if (!groups.has(key)) groups.set(key, []); groups.get(key).push(row);
  }
  for (const rows of groups.values()) result.readings.push({...rows[0], alternatives:[...new Map(rows.map(r => [json(r.value), r.value])).values()]});
  result.readings.push(...result.counts);
  const kinds = maximal(usable.filter(c => c.kind === 'KIND' && c.data.type).map(c => record('contract.population.type', c.data.type, c.span)));
  const invariantKinds = selectPartialReadings(kinds.map(value => ({leaves:[value]})));
  result.readings.push(...invariantKinds.readings); result.undecided.push(...invariantKinds.undecided); result.explored.push(...kinds);
  const types = [...new Set(kinds.map(r => r.value))], window = result.windows.length ? result.windows[0].value : null;
  const semanticContext = {type:types.length === 1 ? types[0] : null, window, mode:window ? 'calendar' : result.quoted.length ? 'search' : null};
  const attributes = usable.filter(c => c.data.attributes || c.data.calendarAttributesR8).flatMap(c =>
    contextualAttributes(c.data.attributes ?? c.data.calendarAttributesR8, semanticContext, {strict:true}).map(value => record('contract.attributes', value, c.span)));
  const entityFrames = usable.filter(c => ['entityFactR8','entityReadbackR8'].includes(c.kind)
    && (hasMarker(c.data,entityAttributeMarkers) || hasMarker(c.data,entityPublicationMarkers))
    && !opaqueSpans.some(span => contains(span,c.span)));
  for (const frame of entityFrames) {
    const ownedAttributes = frame.data.attributes ?? attributes.map(row=>row.value);
    const d = {...clone(frame.data), attributes:[...new Map(ownedAttributes.map(a=>[json(a),clone(a)])).values()]};
    const claim = {a:frame.a,b:frame.b,data:frame.data,slots:frame.claims.map(c=>c.slot).filter(Boolean),
      slotSpans:frame.claims.filter(c=>c.slot).map(c=>({slot:c.slot,a:c.a,b:c.b}))};
    let resolved;
    try { resolved = resolvePartialEntity(d,[claim],view,binding,'R4'); }
    catch (error) {
      if (!(error instanceof PartialEntityResolutionError)) throw error;
      result.refused.push({code:'partial_entity_resolution_failed',path:'contract',span:error.span,
        source:error.source,detail:error.detail,resolverError:error.resolverError,requirement:error.requirement});
      continue;
    }
    const qualified = contextualAttributes(resolved.attributes ?? [],semanticContext,{strict:true});
    if (hasMarker(frame.data,entityAttributeMarkers)) {
      const roles = new Set(qualified.map(a=>a.role));
      const owners = attributes.filter(row=>roles.has(row.value.role));
      const span = [Math.min(frame.span[0],...owners.map(row=>row.span[0])), Math.max(frame.span[1],...owners.map(row=>row.span[1]))];
      for (let i=attributes.length-1;i>=0;i--) if(roles.has(attributes[i].value.role)) attributes.splice(i,1);
      attributes.push(...qualified.map(value=>record('contract.attributes',value,span)));
    }
    if (hasMarker(frame.data,entityPublicationMarkers) && resolved.sourcePage) {
      result.readings.push(record('contract.sourcePages',{kind:resolved.sourcePage.kind,site:clone(context.site),
        scope:'entity',owner:clone(resolved.sourcePage.owner),relation:resolved.sourcePageRelationR7,
        witness:{kind:'page_kind',required:true,structured:true}},frame.span));
    }
  }
  result.readings.push(...maximal(attributes));

  if (contract.population?.window && !result.windows.length) refusal('fabricated_window', 'contract.population.window', [0,raw.length], null, contract.population.window);
  if (present(contract.selection?.N) && !result.counts.some(r => r.value.N === contract.selection.N)
      && !result.numbers.some(n => !n.opaque && n.value === contract.selection.N && !result.windows.some(w => contains(w.span,n.span)))) {
    refusal('fabricated_count', 'contract.selection', [0,raw.length], null, contract.selection);
  }
  const values = contractLeaves(contract).map(r => r.value);
  const numericKey = value => {
    if (typeof value === 'number') return Number.isSafeInteger(value) ? String(value) : null;
    const digits = normalizeTDG(value);
    return /^\d+$/u.test(digits) ? BigInt(digits).toString() : null;
  };
  const includesNumber = (value, n) => typeof value === 'number' ? numericKey(value) === numericKey(n) : typeof value === 'string'
    ? [...value.matchAll(/\d+/gu)].some(m => numericKey(m[0]) === numericKey(n))
    : value && typeof value === 'object' && Object.values(value).some(v => includesNumber(v,n));
  for (const n of result.numbers) {
    // POSITION_RANGE owns both its literal lower bound and upper bound. FIRST
    // retains N only; the independently compared typed selection preserves the
    // range meaning without pretending that its lower-bound token was unread.
    if (values.some(v => includesNumber(v, n.value)) || result.windows.some(w => contains(w.span,n.span))
        || result.counts.some(count => contains(count.span,n.span))) continue;
    refusal('contract_omits_reading', 'contract.number', n.span, n.value, null);
  }
  result.readings = unique(result.readings);
  result.explored = unique([...result.readings, ...result.explored]);
  return result;
}
