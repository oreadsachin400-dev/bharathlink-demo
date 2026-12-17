import {callingFingerprint} from './fingerprint.mjs';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const token=/^[A-Za-z0-9_-]{43}$/;
// Review only. readApproved must be a trusted server repository, never caller input.
// It must join the live challenge, operator approval, account mapping and pending
// public key, scoped to the supplied account/session/nonce. No grants here.
export function createChallengeLoader(readApproved,now=Date.now){
 return async (nonce,account,session)=>{
  if(typeof nonce!=='string'||!token.test(nonce)||typeof account!=='string'||!uuid.test(account)||typeof session!=='string'||!uuid.test(session))return null;
  try{
   const row=await readApproved({nonce,account,session});
   if(!row||row.nonce!==nonce||row.account!==account||row.session!==session||row.consumed!==false||row.approved!==true)return null;
   const {device,blid,approval,fingerprint,issuedAt,expiresAt,approvalExpiresAt}=row;
   const t=now();
   if(![device,blid,approval].every(v=>typeof v==='string'&&uuid.test(v))||typeof fingerprint!=='string'||!token.test(fingerprint))return null;
   if(![issuedAt,expiresAt,approvalExpiresAt].every(Number.isSafeInteger)||issuedAt>t||expiresAt-issuedAt!==60000||expiresAt<=t||approvalExpiresAt<=t)return null;
   const publicKey=Object.freeze({...row.publicKey});
   if(await callingFingerprint(publicKey)!==fingerprint)return null;
   return Object.freeze({context:Object.freeze({nonce,account,session,device,blid,approval,fingerprint}),publicKey,expiresAt:Math.min(expiresAt,approvalExpiresAt)});
  }catch{return null;}
 };
}
