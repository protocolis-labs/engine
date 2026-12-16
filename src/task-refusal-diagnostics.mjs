// C-OPEN / D-315: diagnostic recognition can add information to a refusal,
// never admit a task or supply a semantic operand. Rules below describe source
// syntax/classes, not sites, corpus rows, or previously observed sentences.
import vocabulary from './task-contract-vocabulary.json' with { type: 'json' };

const source=['TASK-DONE-DESIGN-v2 §2.3','TASK-DONE-DESIGN-v2 §2.4','D-315'];
const word='[\\p{L}\\p{M}\\p{N}]+(?:[\u0027’][\\p{L}\\p{M}\\p{N}]+)*';
const number=`(?:[0-9]+|${Object.keys(vocabulary.numbers.values).join('|')})`;
const escape=text=>text.replace(/[.*+?^${}()|[\]\\]/gu,'\\$&');
const phrase=text=>escape(text).replace(/ /gu,'\\s+');
const rules=[];
const add=(code,pattern,group,refinement=false)=>rules.push({code,pattern:new RegExp(pattern,'gidu'),group,refinement});
// All endpoint policies stop at an explicit grammatical boundary. They never
// use an expected fixture span to decide how many source bytes to preserve.
const clauseEnd='(?=\\s+(?:and\\s+(?:list|output|extract|note)|published|released|added|present|for|from|on|at|with|of)\\b|[.,;!?]|$)';
const nominal=`${word}(?:[ \\t]+${word})*?`;
add('lineage','\\bThen\\s+(?:open|click)\\s+[^.,;!?]+');
add('lineage_action',`\\b(?:open|click)\\s+(?:the\\s+)?${nominal}${clauseEnd}`);
add('transaction_action','\\b(?:buy|purchase|book|reserve|submit|subscribe|register|download)\\b');
add('hidden_extremum',`\\bwhich\\s+(?:day|date|time|month|year)\\s+[^.,;!?]*?\\s+is\\s+(?:cheapest|lowest|highest|best|least\\s+expensive)\\b`);
add('aggregation',`\\bwhich\\s+${word}\\s+has\\s+the\\s+(?:most|fewest)\\s+${word}\\b`);
add('aggregation',`\\bnumber\\s+of\\s+(?:(?:daily|weekly|monthly|annual)\\s+)?${word}\\b`);
add('unconsumed_closed_grammar',`\\bhow\\s+many\\s+${nominal}\\s+are\\s+available\\b`);
add('summary','\\b(?:summarize|summarise)\\s+(?:the\\s+)?(?:details|results|findings|information)\\b');
add('judgment','\\b(?:see|decide|determine|judge)\\s+(?:if|whether)\\s+[^.,;!?]+?(?=\\s+(?:Do\\s+not|Only\\s+include|Then\\s+(?:open|click)|Include\\s+only|Use\\s+only|Compare)\\b|[.,;!?]|$)');
add('semantic_selection',`\\bnext\\s+scheduled\\s+${word}\\s+if\\s+(?:listed|available)\\b`);
add('unconsumed_closed_grammar',`\\btop\\s+${number}\\s+${word}\\b`,undefined,true);
add('unconsumed_closed_grammar',`\\bthe\\s+top\\s+(?!${number}\\b)${word}\\b`,undefined,true);
add('unbound_relative_location','\\b(?:in|near|around)\\s+(?:your|my|our)\\s+(?:area|location|vicinity)\\b');
add('vague_window','\\baround\\s+(?:(?:last|next|this)\\s+)?(?:month|week|year|today|tomorrow)\\b');
add('vague_window',`\\bin\\s+(?:a|one)\\s+(?:month|week|year)\\s+for\\s+a\\s+${number}\\s+(?:day|week|month|year)\\s+(?:trip|stay)\\b`);
add('clock_window_unscoped','\\b(?:before|after)\\s+\\d{1,2}(?::\\d{2})?\\s*(?:AM|PM)\\b');
add('unsupported_grid_population','\\b(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)\\s+(?:morning|afternoon|evening|night)\\s+(?:TV|television)\\s+guide\\b');
add('unconsumed_semantic_modifier',`\\blive\\s+(?:${word}\\s+){0,3}broadcast\\b`);
add('unregistered_fare_value_shape','\\b(?:business|first|economy|premium(?:\\s+economy)?)\\s+class\\s+(?:seats|tickets|fares)\\b');
const date=`(?:${Object.keys(vocabulary.months.values).join('|')})\\s+\\d{1,2}(?:,?\\s+\\d{4})?`;
add('unregistered_roundtrip_population',`\\b(?:outbound|leaving|departing)\\s+on\\s+${date}\\s+returning\\s+${date}\\b`);
add('unbounded_mentions','\\bmentioned\\b');
add('unprescribed_modifier','\\b(?:academic|promotional|editorial)\\b');
add('unreviewed_negative_clause','\\bDo\\s+not\\s+(?:include|show|return|list)\\s+[^.,;!?]+');
add('unsupported_constraint','\\bOnly\\s+(?:include|show|return|list)\\s+[^.,;!?]+');
add('unsupported_combined_constraint','\\bInclude\\s+only\\s+(?:items|results|matches|entries)\\b');
add('unsupported_slice_constraint','\\bUse\\s+only\\s+the\\s+(?:results|matches|items|entries)\\s+on\\s+page\\s+\\d+\\b');
add('unsupported_comparison','\\bCompare\\s+[^.,;!?]+');

// Unsupported labels are kept in full, including ordinary modifiers and
// coordinated policy labels. "details" alone remains generic: its meaning
// depends on an enclosing production, and is not independently classified.
const unsupported=vocabulary.unsupported_attributes.values.filter(x=>!['details','topic','topics','description','descriptions','cancellation policy','change fee policy','registration deadlines'].includes(x));
add('unsupported_attribute',`\\b(?:${unsupported.map(phrase).join('|')}|(?:brief\\s+)?descriptions?(?:\\s+of\\s+services)?|(?:training\\s+)?topics?|(?:registration|entry|submission)\\s+deadlines|language\\s+requirements|flight\\s+duration|cancellation(?:\\s+and\\s+change\\s+fee)?\\s+policy|change\\s+fee\\s+policy)\\b`);

// Topics require a relation or a typed population head. The payload itself is
// open text; no topic, organization, locality, brand, or hostname is enumerated.
add('unprescribed_topic',`\\b(?:about|related\\s+to)\\s+${nominal}${clauseEnd}`);
add('unprescribed_topic',`\\btrainings?\\s+for\\s+(${nominal})(?=\\s+on\\b|[.,;!?]|$)`,1);
add('unprescribed_topic',`\\bfor\\s+(?:upcoming\\s+)?(${nominal}\\s+(?:webinars|seminars|workshops))(?=\\s+and\\b|[.,;!?]|$)`,1);
const members=[...new Set(Object.values(vocabulary.member_types.forms).flat().concat(['section','sections','feature','features','update','updates','report','reports','public meeting','public meetings','news','blog','blogs','comic','comics']))].sort((a,b)=>b.length-a.length).map(phrase).join('|');
add('disjunctive_population',`\\b(?:${members})\\s+or\\s+(?:${members})\\b`);
add('unconsumed_population',`\\bschedule\\s+for\\s+the\\s+(${nominal})(?=\\s+for\\s+the\\s+(?:(?:current|next|upcoming|past)\\s+)?(?:day|week|month|year)\\b)`,1);
add('unconsumed_population',`\\bschedule\\s+for\\s+(?:upcoming\\s+)?(${nominal}\\s+and\\s+${nominal})(?=\\s+events\\b)`,1);

const overlaps=(a,b)=>a[0]<b[1]&&b[0]<a[1];
const validSpan=(span,length)=>Array.isArray(span)&&span.length===2&&span.every(Number.isSafeInteger)&&span[0]>=0&&span[1]>span[0]&&span[1]<=length;
function sourceTokens(text) {
  return [...text.matchAll(/[\p{L}\p{M}\p{N}]+(?:['’][\p{L}\p{M}\p{N}]+)*|[^\s]/gu)]
    .map((m,id)=>({id,span:[m.index,m.index+m[0].length]}));
}

/** Additive diagnostics for an already refused source. retainedSpans contains
 * only independently validated whole constituents/frames, never failed claims.
 * The caller remains responsible for admission and complete residue inventory.
 */
export function specificRefusalDiagnostics(text,{retainedSpans=[],partialCore=false}={}) {
  if(typeof text!=='string'||!text.length)return [];
  const retained=retainedSpans.filter(span=>validSpan(span,text.length)).map(span=>[...span]);
  // Head politeness is independently grammatical even when the core failed.
  let head=0;
  const polite=vocabulary.frames.find(f=>f.id==='FR-POLITE').values;
  while(head<text.length){
    const m=new RegExp(`^\\s*(?:${polite.map(phrase).join('|')})\\b\\s*`,'iu').exec(text.slice(head));
    if(!m)break;
    retained.push([head,head+m[0].length]);head+=m[0].length;
  }
  // A quoted label is literal source, even in an otherwise failed request.
  // Its words must not be reinterpreted as new actions, topics or ranking
  // syntax. The generic residue partition below still names its full interior.
  const quoted=[...text.matchAll(/"[^"\n]*"|“[^”\n]*”|(?<![\p{L}\p{M}\p{N}])'[^'\n]*'(?![\p{L}\p{M}\p{N}])|‘[^’\n]*’/gu)].map(m=>[m.index,m.index+m[0].length]);
  const found=[];
  for(const {code,pattern,group,refinement} of rules){
    pattern.lastIndex=0;
    for(const match of text.matchAll(pattern)){
      const span=match.indices[group??0];
      if(!span||retained.some(r=>overlaps(r,span))||quoted.some(r=>overlaps(r,span)))continue;
      // This is a source inventory, not a semantic reader. Ambiguity codes
      // survive only from the compiler/verifier results merged by the caller.
      found.push({code,span:[...span],refinement});
    }
  }
  // An unmatched delimiter supplies no competing query readings. Retain both
  // exact old intervals as residue, including the opening mark and punctuation.
  const unmatched=[...text.matchAll(/["“”]/gu)].find(m=>!quoted.some(q=>q[0]<=m.index&&m.index<q[1]));
  if(unmatched){
    const before=text.slice(0,unmatched.index).trimEnd();
    if(before)found.push({code:'unconsumed_closed_grammar',span:[0,before.length]});
    found.push({code:'unconsumed_closed_grammar',span:[unmatched.index,text.length]});
  }
  // Prefer a semantic phrase's complete diagnostic over a contained label in
  // the gap partition (e.g. "summarize the details"). Both named reasons remain.
  const punctuation=[];
  // Punctuation is grammatical glue. Domain periods and quotation delimiters
  // split generic residue spans; apostrophes, ampersands and hyphens stay inside
  // a phrase. The delimiter itself is still inventoried by the caller's TOK-1.
  for(const m of text.matchAll(/[.,;!?()"“”]/gu))punctuation.push([m.index,m.index+m[0].length]);
  const gap=(a,b)=>{
    const m=/\S(?:[\s\S]*\S)?/u.exec(text.slice(a,b));
    if(m){
      const span=[a+m.index,a+m.index+m[0].length];
      found.push({code:'unconsumed_closed_grammar',span});
      if(partialCore)found.push({code:'unconsumed_clause',span:[...span]});
    }
  };
  // Scalar/temporal refinement names are additive to the structural residue
  // envelope. Keep that envelope as well as the more detailed partition, so
  // newly recognized comparisons or window spellings cannot erase a formerly
  // generic clause. These are two semantic levels, not arbitrary span subsets.
  const refinements=new Set(['hidden_extremum','vague_window','clock_window_unscoped','semantic_selection']);
  const named=[...found];
  for(const level of [named,named.filter(r=>!r.refinement&&!refinements.has(r.code))]){
    const cuts=[...retained,...punctuation,...level.map(r=>r.span)].sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
    let at=0;
    for(const [a,b] of cuts){if(a>at)gap(at,a);at=Math.max(at,b);}
    if(at<text.length)gap(at,text.length);
  }
  const tokens=sourceTokens(text);
  return [...new Map(found.map(r=>[`${r.code}:${r.span}`,r])).values()]
    .sort((a,b)=>a.span[0]-b.span[0]||a.span[1]-b.span[1]||a.code.localeCompare(b.code))
    .map(({code,span})=>({code,span,text:text.slice(...span),clause:text.slice(...span),source:[...source],
      sourceUTF16Span:[...span],sourceUTF8Span:span.map(n=>Buffer.byteLength(text.slice(0,n))),
      tokenIds:tokens.filter(t=>t.span[0]>=span[0]&&t.span[1]<=span[1]).map(t=>t.id)}));
}
