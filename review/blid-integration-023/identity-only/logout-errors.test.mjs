import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source=readFileSync(new URL('./checkpoint-v6.js',import.meta.url),'utf8');
const req=source.split('\n').find(x=>x.startsWith('async function req('));
const logout=source.split('\n').find(x=>x.startsWith('async function logout('));
for(const [name,error,expected] of [['session',{code:'P0001',message:'SESSION_REQUIRED'},'PASS: old token denied.'],['profile',{code:'P0001',message:'PROFILE_REQUIRED'},'INCONCLUSIVE'],['unknown',{code:'OTHER',message:'SESSION_REQUIRED'},'INCONCLUSIVE'],['invalid',null,'INCONCLUSIVE']]){
let calls=0,message='';
const ctx=vm.createContext({permitted:true,KEY:'synthetic',API:'https://test.invalid',access:'synthetic',epoch:0,AbortSignal,reset(){ctx.epoch++;ctx.access=null;},status(s){message=s;},fetch:async()=>{calls++;if(calls===1)return {ok:true,status:200,json:async()=>({environment:'TEST',identity_state:'NOT_ISSUED'})};if(calls===2)return {ok:true,status:204};return {ok:false,status:400,json:async()=>{if(!error)throw Error('invalid');return error;}};}});
await vm.runInContext(req+'\n'+logout+'\nasync function rpc(n,a,t){return req("/rest/v1/rpc/"+n,"POST",a,t)}\nlogout()',ctx);
assert.equal(calls,3);assert.ok(message.includes(expected),message);console.log('PASS '+name);
}
