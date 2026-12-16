// Exact observed leaves for failed proof checks. Absence is explicit and never
// represented as an invented source value. This module performs no page reads.
const exact=value=>{
  if(value===undefined)return {absent:true};
  if(typeof value==='number'&&!Number.isFinite(value))return {type:'number',value:String(value)};
  if(typeof value==='bigint')return {type:'bigint',value:String(value)};
  if(Array.isArray(value))return value.map(exact);
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([key,child])=>[key,exact(child)]));
  return value;
};
export function proofFact(path, observed, expected, reason) {
  return {path, ...(observed === undefined ? {absent:true} : {observed:exact(observed)}),
    ...(expected === undefined ? {} : {expected:exact(expected)}), ...(reason ? {reason} : {})};
}
export function proofLeaves(path, value) {
  if(value && typeof value === 'object' && Object.keys(value).length) {
    return Object.entries(value).flatMap(([key,child])=>proofLeaves(Array.isArray(value)?`${path}[${key}]`:`${path}.${key}`,child));
  }
  return [proofFact(path,value)];
}

// Diagnose an already failed comparison without treating its agreeing
// siblings as failures. The caller retains its actual equality semantics.
export function proofDifferenceFacts(leftPath,left,rightPath,right,equal,reason) {
  const result=[],object=value=>value!==null&&typeof value==='object';
  const child=(path,key,value)=>Array.isArray(value)&&/^(?:0|[1-9]\d*)$/u.test(key)?`${path}[${key}]`:
    /^[A-Za-z_$][\w$]*$/u.test(key)?`${path}.${key}`:`${path}[${JSON.stringify(key)}]`;
  const pair=(ap,a,bp,b)=>result.push(proofFact(ap,a,b,reason),proofFact(bp,b,a,reason));
  const visit=(ap,a,bp,b,presenceDiffers=false)=>{
    if(!presenceDiffers&&equal(a,b))return;
    if(!object(a)||!object(b)||Array.isArray(a)!==Array.isArray(b)){pair(ap,a,bp,b);return;}
    const keys=new Set([...Object.keys(a),...Object.keys(b)]);
    if(keys.size===0){pair(ap,a,bp,b);return;}
    for(const key of keys){
      const hasA=Object.hasOwn(a,key),hasB=Object.hasOwn(b,key);
      visit(child(ap,key,a),hasA?a[key]:undefined,child(bp,key,b),hasB?b[key]:undefined,hasA!==hasB);
    }
  };
  visit(leftPath,left,rightPath,right);return result;
}
