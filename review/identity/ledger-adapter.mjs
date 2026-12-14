import {inspectEvidenceFields} from './provider-evidence-fields.mjs';
// Review only: no live ledger connection. Never pass client-supplied match decisions to SQL.
export function prepareLedgerReview(expected,payload,signature,key,now){
 const checked=inspectEvidenceFields(expected,payload,signature,key,now);
 if(!checked.matched)return {action:'REJECTED',reason:checked.reason,writeAllowed:false,blid:null};
 return {action:'PENDING',reason:'SESSION_BOUND_LEDGER_ADAPTER_NOT_RELEASED',writeAllowed:false,blid:null};
}
// Future transaction must recheck live session, challenge ownership and expiry,
// consume unique provider evidence, and apply outcome atomically.
// Existing synthetic issuance function is not a production authorization boundary.
