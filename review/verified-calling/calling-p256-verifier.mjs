import {webcrypto} from 'node:crypto';
import {fingerprint} from './enrolment-proof.mjs';
// Private verifier candidate; no endpoint or database grants.
// loadContext must return server-authenticated session and enrolled public key.
// loadChallenge must return immutable server-generated request context.
// executeVerified must atomically recheck context, authority, expiry and consume nonce.
export function createCallingVerifier({loadContext,loadChallenge,executeVerified}){
 return async (token,request)=>{
  const denied={status:'DENIED'};
  try{
   const {device,nonce,op,ref,code,signature}=request;
   const c=await loadContext(token,device);
   if(!c||c.environment!=='TEST'||c.active!==true||c.allowed!==true)return denied;
   const n=await loadChallenge(nonce);
   if(!n||n.nonce!==nonce||n.account!==c.account||n.session!==c.session||n.blid!==c.blid||n.device!==device||n.op!==op||n.ref!==ref||n.key!==await fingerprint(c.jwk)||n.used!==false)return denied;
   if(!['SEARCH','INVITE','ISSUE','OPEN','BLOCK','REPORT'].includes(op)||typeof code!=='string'&&code!==null)return denied;
   const digest=Buffer.from(await webcrypto.subtle.digest('SHA-256',Buffer.from(code??''))).toString('hex');
   if(n.digest!==digest||!Number.isSafeInteger(n.issued)||!Number.isSafeInteger(n.expires)||n.expires-n.issued!==60000||Date.now()<n.issued||Date.now()>=n.expires)return denied;
   if(typeof signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(signature))return denied;
   const sig=Buffer.from(signature,'base64url');if(sig.length!==64||sig.toString('base64url')!==signature)return denied;
   const msg=Buffer.from(JSON.stringify(['BLID_CALL_P256_V1','fsdusofbpwdrdvgexxyw',n.account,n.session,n.blid,n.device,n.op,n.ref,n.digest,n.key,n.nonce,n.issued,n.expires]));
   const key=await webcrypto.subtle.importKey('jwk',{kty:'EC',crv:'P-256',x:c.jwk.x,y:c.jwk.y},{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
   if(!await webcrypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,sig,msg))return denied;
   return await executeVerified({challenge:n,code})??denied;
  }catch{return denied;}
 };
}
