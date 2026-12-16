import {identityView} from './identity.mjs';
// Isolated TEST profile renderer; no login, network or storage here.
export function renderProfile(host,status,profile){
 const v=identityView(status,profile);
 const label=v.state==='SYNTHETIC_TEST_ONLY'?'Synthetic TEST BLID: '+v.blid:v.state==='NOT_ISSUED'?'Permanent BLID: Not issued':'Permanent BLID: Status unavailable';
 host.textContent=label+' | Person identity: Not verified | TEST only';
 return v;
}
