import {verifySyntheticResponse} from './provider-signature.mjs';
import {inspectProviderContext} from './provider-context.mjs';
// Synthetic review only. expected and key must be trusted server inputs.
export function inspectSignedEvidence(expected,payload,signature,key,now){
 const result=(reason,matched=false)=>({reason,matched,issuanceAllowed:false,personVerified:false,blid:null});
 try {
 if(!verifySyntheticResponse(payload,signature,key))return result('INVALID_SIGNATURE');
 const response=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(payload));
 const context=inspectProviderContext(expected,response,now);
 if(!context.contextMatched)return result(context.reason);
 return result('SYNTHETIC_ONLY',true);
 }catch{return result('INVALID_RESPONSE');}
}
