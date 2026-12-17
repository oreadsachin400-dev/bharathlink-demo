import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {createSessionAdapter} from './session-adapter.mjs';
const now=Math.floor(Date.now()/1000);
const claims={iss:'https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1',aud:'authenticated',role:'authenticated',is_anonymous:false,sub:randomUUID(),session_id:randomUUID(),iat:now-10,exp:now+60};
const expected={sub:claims.sub,session_id:claims.session_id,role:'authenticated',is_anonymous:false};
const valid=await createSessionAdapter(async bearer=>{assert.equal(bearer,'synthetic');return claims;})('synthetic');
assert.deepEqual(valid,expected);assert.ok(Object.isFrozen(valid));
console.log('PASS valid claims');
const cases=[['wrong issuer',{iss:'https://invalid.example'}],['wrong audience',{aud:'anon'}],['wrong role',{role:'anon'}],['anonymous',{is_anonymous:true}],['expired',{exp:now-1}],['future issued',{iat:now+60}],['future not-before',{nbf:now+60}],['malformed timestamp',{exp:'123'}],['malformed subject',{sub:'invalid'}],['missing session',{session_id:undefined}]];
for(const [name,patch] of cases){assert.equal(await createSessionAdapter(async()=>({...claims,...patch}))('synthetic'),null);console.log('PASS '+name);}
assert.equal(await createSessionAdapter(async()=>{throw Error('unavailable');})('synthetic'),null);console.log('PASS verifier failure');
assert.equal(await createSessionAdapter(async()=>null)('synthetic'),null);console.log('PASS no claims');
let signal;
assert.equal(await createSessionAdapter(async(_,s)=>{signal=s;return new Promise(()=>{});},{timeoutMs:10})('synthetic'),null);assert.equal(signal.aborted,true);console.log('PASS timeout');
let called=false;
assert.equal(await createSessionAdapter(async()=>{called=true;return claims;})(''),null);assert.equal(called,false);console.log('PASS empty bearer');
console.log('15/15 PASS (mock verifier only)');
