import assert from 'node:assert/strict';
import {webcrypto,randomUUID,randomBytes} from 'node:crypto';
import {callingFingerprint} from './fingerprint.mjs';
import {transcript} from './signature.mjs';
import {createReviewGateway} from './gateway.mjs';
const s=webcrypto.subtle;
const kp=await s.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
const publicKey=await s.exportKey('jwk',kp.publicKey);
const context={account:randomUUID(),session:randomUUID(),device:randomUUID(),blid:randomUUID(),approval:randomUUID(),nonce:randomBytes(32).toString('base64url'),fingerprint:await callingFingerprint(publicKey,s)};
const signature=new Uint8Array(await s.sign({name:'ECDSA',hash:'SHA-256'},kp.privateKey,transcript(context)));
const input={bearer:'synthetic',nonce:context.nonce,signature};
const claims={sub:context.account,session_id:context.session,role:'authenticated',is_anonymous:false};
async function run(name,{claim=claims,record={context,publicKey,expiresAt:Date.now()+60000},role='blid_bootstrap_verifier_candidate',ok=true,request=input,expected=false,writes=0}={}){
 let count=0;
 const gateway=createReviewGateway({verifySession:async()=>claim,loadChallenge:async()=>record,
 withRestrictedTransaction:async fn=>fn({query:async(sql,args)=>{
 if(sql==='select current_user as role')return {rows:[{role}]};
 count++;
 assert.equal(sql,'select blid_call_test.finish_bootstrap_candidate($1,$2,$3,$4,$5,$6,$7,$8,$9) as ok');
 assert.deepEqual(args,[context.nonce,context.account,context.session,context.device,context.blid,context.fingerprint,publicKey.x,publicKey.y,context.approval]);
 return {rows:[{ok}]};
 }})});
 assert.equal(await gateway(request),expected);assert.equal(count,writes);console.log('PASS '+name);
}
await run('valid proof',{expected:true,writes:1});
await run('missing claims',{claim:null});
await run('anonymous',{claim:{...claims,is_anonymous:true}});
await run('wrong role',{claim:{...claims,role:'anon'}});
await run('wrong account',{claim:{...claims,sub:randomUUID()}});
await run('wrong session',{claim:{...claims,session_id:randomUUID()}});
await run('missing challenge',{record:null});
await run('expired challenge',{record:{context,publicKey,expiresAt:0}});
await run('wrong nonce',{request:{...input,nonce:randomBytes(32).toString('base64url')}});
await run('invalid signature',{request:{...input,signature:new Uint8Array(64)}});
await run('wrong database role',{role:'postgres'});
await run('database denial',{ok:false,writes:1});
let lookups=0;
const denied=async verifier=>{
 const gateway=createReviewGateway({verifySession:verifier,loadChallenge:async()=>{lookups++;throw Error('unexpected lookup');},withRestrictedTransaction:async()=>{throw Error('unexpected transaction');}});
 assert.equal(await gateway(input),false);
 assert.equal(lookups,0);
};
await denied(async()=>{throw Error('verifier unavailable');});
console.log('PASS unavailable verifier');
await denied(async()=>({...claims,sub:'invalid'}));
console.log('PASS malformed account');
await denied(async()=>({...claims,session_id:undefined}));
console.log('PASS missing session');
await denied(async()=>({...claims,session_id:'invalid'}));
console.log('PASS malformed session');
await denied(async()=>({...claims,sub:null}));
console.log('PASS missing account');
console.log('17/17 PASS (mock dependencies only)');
