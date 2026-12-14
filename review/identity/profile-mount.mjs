import {loadIdentityStatus,renderIdentityStatus} from './blid-status.mjs';
// Call from authenticated TEST profile lifecycle only. No identity issuance.
export function mountIdentityProfile({client,element}) {
 let generation=0, disposed=false;
 const clear=()=>{generation++;element.textContent='Identity status unavailable';};
 const refresh=async()=>{
  const ticket=++generation;
  element.textContent='Checking identity status…';
  const status=await loadIdentityStatus(client);
  if(!disposed&&ticket===generation)renderIdentityStatus(element,status);
 };
 const {data}=client.auth.onAuthStateChange((event)=>{
  clear();
  if(event==='SIGNED_IN'||event==='TOKEN_REFRESHED'||event==='INITIAL_SESSION')
   queueMicrotask(()=>{if(!disposed)void refresh();});
 });
 return {refresh,dispose(){disposed=true;clear();data.subscription.unsubscribe();}};
}
