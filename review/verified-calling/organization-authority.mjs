// REVIEW ONLY. Server-side policy contract, not a database adapter.
// All records must be loaded from authoritative storage, never caller payloads.
export function authorizeOrganizationCall({session,organization,endpoint,authority,call}, now=Date.now()){
 const active=r=>r?.status==='VERIFIED' && Number.isFinite(r.expiresAt) && r.expiresAt>now && r.revoked!==true;
 const deny=()=>({allowed:false,reason:'AUTHORITY_NOT_ESTABLISHED'});
 if(!Number.isFinite(now)||!session?.userId||session.active!==true||!Number.isFinite(session.expiresAt)||session.expiresAt<=now) return deny();
 if(!active(organization)||!active(endpoint)||!active(authority)) return deny();
 if(!organization.id||!endpoint.id||!authority.id||!call?.id||!call.recipientId) return deny();
 if(endpoint.organizationId!==organization.id||authority.organizationId!==organization.id||authority.userId!==session.userId||authority.endpointId!==endpoint.id||call.callerId!==session.userId||call.endpointId!==endpoint.id) return deny();
 if(!Array.isArray(authority.scopes)||!authority.scopes.includes('ORG_CALL')) return deny();
 return {allowed:true,callId:call.id,organizationId:organization.id,authorityId:authority.id,endpointId:endpoint.id,expiresAt:Math.min(session.expiresAt,organization.expiresAt,endpoint.expiresAt,authority.expiresAt,now+60000)};
}
