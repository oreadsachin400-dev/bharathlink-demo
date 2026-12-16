import assert from 'node:assert/strict';
import {verifyLogout} from './logout-diagnostic.mjs';
for(const [label,after,expected] of [['denied401','HTTP_401','PASS_DENIED'],['denied403','HTTP_403','PASS_DENIED'],['retained',null,'FAIL_ACCESS_RETAINED'],['network','NETWORK','INCONCLUSIVE'],['ambiguous400','HTTP_400','INCONCLUSIVE'],['server500','HTTP_500','INCONCLUSIVE']]){
let calls=0,loggedOut=false;
const result=await verifyLogout({token:'synthetic-only',rpc:async(name,args,t)=>{assert.equal(t,'synthetic-only');assert.equal(name,'get_my_blid_status_v1');if(++calls===1)return {environment:'TEST',identity_state:'NOT_ISSUED'};assert.ok(loggedOut);if(after)throw Error(after);return {};},logout:async()=>{loggedOut=true;}});
assert.equal(result,expected);assert.equal(calls,2);console.log('PASS',label);
}
assert.equal(await verifyLogout({token:null}),'INCONCLUSIVE');
assert.equal(await verifyLogout({token:'synthetic',rpc:async()=>({environment:'DEMO'}),logout:async()=>{throw Error('unexpected');}}),'INCONCLUSIVE');
assert.equal(await verifyLogout({token:'synthetic',rpc:async()=>({environment:'TEST',identity_state:'NOT_ISSUED'}),logout:async()=>{throw Error('NETWORK');}}),'INCONCLUSIVE');
console.log('PASS missing token, wrong environment, logout failure');
