import {inspectSignedEvidence} from './provider-pipeline.mjs';
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
export function inspectEvidenceFields(expected,payload,signature,key,now){
 const denied=reason=>({reason,matched:false,issuanceAllowed:false,personVerified:false,blid:null});
 try{
 const bytes=Buffer.from(payload);
 const checked=inspectSignedEvidence(expected,bytes,signature,key,now);
 if(!checked.matched)return denied(checked.reason);
 const r=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
 if(!uuid(r.evidenceId))return denied('INVALID_EVIDENCE_ID');
 if(!['NO_MATCH','EXACT_MATCH','POSSIBLE_MATCH','UNKNOWN','UNAVAILABLE'].includes(r.outcome))return denied('INVALID_OUTCOME');
 return {...denied('SYNTHETIC_ONLY'),matched:true,evidenceId:r.evidenceId,outcome:r.outcome};
 }catch{return denied('INVALID_RESPONSE');}
}
// Review only. No ledger writes, real provider trust or issuance.
