import {inspectEvidenceFields} from './provider-evidence-fields.mjs';
// Review only: expected context and key must originate from trusted server records.
// No SQL execution or release switch is exposed.
export function prepareLedgerReview(expected,payload,signature,key,now){
 const reject=reason=>({action:'REJECTED',reason,writeAllowed:false,blid:null});
 if(!Buffer.isBuffer(payload)||payload.length===0||payload.length>16384)return reject('INVALID_PAYLOAD');
 if(expected?.provider!=='SYNTHETIC_TEST_ONLY')return reject('PROVIDER_NOT_RELEASED');
 const checked=inspectEvidenceFields(expected,payload,signature,key,now);
 if(!checked.matched)return reject(checked.reason);
 if(checked.outcome==='NO_MATCH')return {action:'PENDING',reason:'ISSUANCE_DISABLED',writeAllowed:false,blid:null};
 return {action:'PENDING',reason:'SESSION_BOUND_LEDGER_ADAPTER_NOT_RELEASED',writeAllowed:false,blid:null,
  reviewArguments:[expected.accountId,expected.sessionId,expected.challengeId,checked.evidenceId,checked.outcome]};
}
// reviewArguments are an internal review contract, not authorization to write.
// Future trusted adapter must reload context, validate live session and atomically consume evidence.
