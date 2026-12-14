// REVIEW ONLY: challenge issuance orchestration. No live adapter.
// Global device release hold is a hard denial, even for existing signing keys.
export async function issueCallChallenge({transaction,sessionId,callId,authorityId,deviceId}){
 const denied={allowed:false,reason:'CHALLENGE_NOT_AVAILABLE'};
 try{return await transaction(async tx=>{
  const r=await tx.loadLockedChallengeContext({sessionId,callId,authorityId,deviceId});
  const now=await tx.currentTimeMs();
  if(!r||!Number.isSafeInteger(now)||r.releaseState!=='PRODUCTION_APPROVED')return denied;
  const {session,call,authority,organization,endpoint,device,membership}=r;
  const active=x=>x?.status==='VERIFIED'&&x.revoked===false&&Number.isSafeInteger(x.expiresAt)&&x.expiresAt>now;
  if(!session||session.id!==sessionId||session.active!==true||!Number.isSafeInteger(session.expiresAt)||session.expiresAt<=now||!call||call.id!==callId||call.eligible!==true||call.callerId!==session.userId||!call.recipientId||call.recipientId===session.userId||!Number.isSafeInteger(call.expiresAt)||call.expiresAt<=now)return denied;
  if(!active(authority)||!active(organization)||!active(endpoint)||!active(device)||authority.id!==authorityId||device.id!==deviceId||device.userId!==session.userId||authority.userId!==session.userId||authority.organizationId!==organization.id||authority.endpointId!==endpoint.id||endpoint.organizationId!==organization.id||membership?.active!==true||membership.userId!==session.userId||membership.organizationId!==organization.id||device.canonicalTrustVerified!==true)return denied;
  const expiresAt=Math.min(now+60000,session.expiresAt,call.expiresAt,authority.expiresAt,organization.expiresAt,endpoint.expiresAt,device.expiresAt);
  const challenge=await tx.insertUniqueChallenge({sessionId,callId,authorityId,deviceId,callerId:session.userId,recipientId:call.recipientId,organizationId:organization.id,endpointId:endpoint.id,issuedAt:now,expiresAt});
  if(!challenge?.nonce)return denied;
  return {allowed:true,nonce:challenge.nonce,issuedAt:now,expiresAt};
 });}catch{return denied;}
}
// All context must be authoritative locked rows. No client flags.
// Existing SECURITY_HOLD must map to denial. No release override in this module.
