// Review only. Never issue identity or infer verification from a phone number.
export function identityStatus(value) {
 const fallback={label:'Identity status unavailable',blid:null,personVerified:false,environment:'TEST'};
 if(!value || value.schema_version!==1 || value.environment!=='TEST') return fallback;
 if(value.identity_state==='NOT_ISSUED' && value.blid===null && value.person_verified===false)
 return {...fallback,label:'Permanent BLID not issued — authorised identity provider pending'};
 return fallback;
}
export async function loadIdentityStatus(client){
 try {const {data,error}=await client.rpc('get_my_blid_status_v1');return identityStatus(error?null:data);}
 catch{return identityStatus(null);}
}
export function renderIdentityStatus(element,status){
 element.textContent=status.label;
}
