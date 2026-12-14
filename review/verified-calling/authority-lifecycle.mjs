// REVIEW ONLY: pure policy for grant issuance/revocation, not a live endpoint.
// All inputs except requested identifiers must be loaded from locked server records.
const active=(r,now)=>r?.verification_status==='verified' && Number.isSafeInteger(r.expiresAt) && r.expiresAt>now;
const member=(r,org,user)=>r?.entity_id===org && r.user_id===user && r.member_status==='active';
const sessionOk=(s,now)=>s?.active===true && typeof s.userId==='string' && Number.isSafeInteger(s.expiresAt)&&s.expiresAt>now;
export function mayIssue({session,issuer,target,organization,endpoint,request},now){
 if(!Number.isSafeInteger(now)||!sessionOk(session,now)||!request||!active(organization,now)||!active(endpoint,now)||endpoint.revoked_at!==null) return false;
 if(!organization.id||!endpoint.id||endpoint.entity_id!==organization.id||request.organizationId!==organization.id||request.endpointId!==endpoint.id||endpoint.endpoint_type!=='mobile') return false;
 if(!member(issuer,organization.id,session.userId)||issuer.member_role!=='owner'||!member(target,organization.id,request.userId)||request.userId===session.userId) return false;
 return Number.isSafeInteger(request.expiresAt)&&request.expiresAt>now&&request.expiresAt<=Math.min(organization.expiresAt,endpoint.expiresAt,now+30*86400000);
}
export function mayRevoke({session,issuer,grant},now){
 return Number.isSafeInteger(now)&&sessionOk(session,now)&&!!grant?.organization_id&&member(issuer,grant.organization_id,session.userId)&&issuer.member_role==='owner'&&grant.revoked_at===null;
}
// Owner-only, no self-issuance, 30-day maximum are conservative review defaults.
// Owner provenance and session validity must be independently established.
// Revocation must remain available even when organization verification expires.
// No reactivation; database transaction must serialize grant and revocation.
