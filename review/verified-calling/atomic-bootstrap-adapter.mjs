import {verify,fingerprint} from './enrolment-proof.mjs';
// Private server adapter candidate. Dependencies are trusted server-only functions.
// No client RPC, database grants, or Calling access.
export function createAtomicBootstrap({authenticate,loadApprovedChallenge,finishBootstrap}){
 return async (token,nonce,proof)=>{
  const denied={status:'DENIED'};
  try{
   if(typeof nonce!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(nonce))return denied;
   const s=await authenticate(token);
   if(!s||s.environment!=='TEST'||!s.account||!s.session)return denied;
   const record=await loadApprovedChallenge(nonce);
   if(!record||!record.approvalId||!record.blid||record.challenge.nonce!==nonce)return denied;
   const c=Object.freeze({...record.challenge});
   const jwk=Object.freeze({...proof.jwk});
   const p={account:s.account,session:s.session,device:proof.device,jwk,signature:proof.signature};
   if(!await verify(c,p)||await fingerprint(jwk)!==c.key)return denied;
   // Transaction must independently recheck live session, immutable challenge,
   // exact approval ID, BLID ownership and canonical fingerprint.
   const ok=await finishBootstrap({nonce,account:s.account,session:s.session,device:p.device,blid:record.blid,fingerprint:c.key,x:jwk.x,y:jwk.y,approvalId:record.approvalId});
   return ok===true?{status:'SYNTHETIC_DEVICE_REGISTERED'}:denied;
  }catch{return denied;}
 };
}
