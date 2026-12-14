// REVIEW ONLY. No production adapter or endpoint is enabled.
// transaction must serialize all relevant authority/device revocations with
// acceptance, load authoritative records and consume the challenge atomically.
// Never implement this contract with independent REST reads and writes.
import {authorizeOrganizationCall} from './organization-authority.mjs';
import {verifyCallSignature} from './call-signature.mjs';
export async function authenticateOrganizationCall({transaction,sessionId,callId,signature}) {
 const denied={allowed:false,reason:'CALL_AUTHENTICATION_FAILED'};
 try {
  return await transaction(async tx=>{
   const r=await tx.loadLockedContext({sessionId,callId});
   const now=await tx.currentTimeMs();
   if(!r || r.session?.id!==sessionId || r.call?.id!==callId) return denied;
   const a=authorizeOrganizationCall(r,now);
   const d=r.device,c=r.challenge;
   if(!a.allowed || !d || d.status!=='VERIFIED' || d.revoked!==false || d.userId!==r.session.userId || d.id!==r.call.deviceId || !Number.isSafeInteger(d.expiresAt) || d.expiresAt<=now || !c || c.consumed!==false || c.callId!==callId || c.sessionId!==sessionId || c.deviceId!==d.id) return denied;
   const expectedContext={callId,callerId:r.session.userId,recipientId:r.call.recipientId,organizationId:a.organizationId,endpointId:a.endpointId,authorityId:a.authorityId,deviceId:d.id,nonce:c.nonce,issuedAt:c.issuedAt,expiresAt:c.expiresAt};
   if(c.expiresAt>Math.min(a.expiresAt,d.expiresAt) || !verifyCallSignature({expectedContext,trustedPublicJwk:d.signingPublicJwk,signature},now)) return denied;
   // Adapter must recheck expiry using database time, and consume both call and
   // nonce with unique constraints. Failure must roll back any acceptance.
   if(await tx.consumeAndRecord({expectedContext,sessionId})!==true) return denied;
   return {allowed:true,callId,organizationId:a.organizationId,authorityId:a.authorityId,endpointId:a.endpointId,expiresAt:c.expiresAt};
  });
 } catch {return denied;}
}
