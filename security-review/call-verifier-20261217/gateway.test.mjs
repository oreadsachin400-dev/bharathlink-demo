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
console.log('12/12 PASS (mock dependencies only)');
