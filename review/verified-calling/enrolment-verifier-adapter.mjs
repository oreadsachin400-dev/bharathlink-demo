import {verify} from './enrolment-proof.mjs';
// Offline integration contract. Dependencies must be private server adapters.
// No public endpoint, trust grant, or credential provisioning.
export function createEnrolmentVerifier({authenticate,loadChallenge,consumeApproved}){
 return async function complete(token,nonce,proof){
  try{
   if(typeof nonce!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(nonce))return {status:'DENIED'};
   const session=await authenticate(token);
   if(!session||session.environment!=='TEST'||!session.account||!session.session)return {status:'DENIED'};
   const c=await loadChallenge(nonce);
   if(!c||c.nonce!==nonce)return {status:'DENIED'};
   const p={account:session.account,session:session.session,device:proof.device,jwk:proof.jwk,signature:proof.signature};
   if(!await verify(c,p))return {status:'DENIED'};
   // Private transaction must recheck live session, exact immutable challenge,
   // operator approval and expiry. No client-provided verification boolean.
   const consumed=await consumeApproved({nonce,account:p.account,session:p.session,device:p.device,fingerprint:c.key});
   return {status:consumed===true?'PROOF_CONSUMED_ONLY':'DENIED'};
  }catch{return {status:'DENIED'};}
 };
}
