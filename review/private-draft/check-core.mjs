// Offline boundary tests. No live credential, account, socket or device.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext,Script} from 'node:vm';
import {acceptFrame,mediaScope,publicPair} from './secure-core.mjs';
const html=readFileSync(process.argv[2],'utf8'),js=html.split('<script>')[1].split('</script>')[0];
new Script(js);
const owner=crypto.randomUUID(),peer=crypto.randomUUID(),cid=crypto.randomUUID();
const keys=await Promise.all(['ECDH','ECDSA'].map(async name=>{
 const k=await crypto.subtle.generateKey({name,namedCurve:'P-256'},false,name==='ECDH'?['deriveBits']:['sign','verify']);
 const {x,y,crv,kty}=await crypto.subtle.exportKey('jwk',k.publicKey);
 return {x,y,crv,kty};
}));
const [a,b]=keys;
assert.deepEqual(await publicPair(a,b),keys);
await assert.rejects(publicPair(a,{...b,x:a.x}));
await assert.rejects(publicPair(a,{...b,y:'A'.repeat(43)}));
await assert.rejects(publicPair(a,{...b,use:'enc'}));
await assert.rejects(publicPair(a,{...b,d:'rejected'}));
console.log('PASS public point import and rejection of shared coordinate, invalid point, wrong use, private field');
for(const topic of ['realtime:bl-call-'+cid,'realtime:bl-video-'+cid]){
 const m={topic,event:'broadcast',join_ref:'2',payload:{event:'offer',payload:{call_id:cid}}};
 assert(acceptFrame(m,topic,'2',true));
 assert(!acceptFrame(m,topic,'2',false));
 assert(!acceptFrame(m,topic,'3',true));
 assert(!acceptFrame(m,topic+'other','2',true));
 assert(!acceptFrame({...m,payload:{event:'offer',payload:{}}},topic,'2',true));
 assert(!acceptFrame({topic,event:'phx_reply',ref:null},topic,null,false));
}
assert.equal(js.split("if(m.event==='broadcast'&&acceptFrame(").length,3);
console.log('PASS two direct socket gates: current join, pre-join, stale ref, foreign topic, malformed call, null join');
const backend={enrollmentFence:()=>()=>{if(retired)throw Error('locked')},activate:async()=>{
 if(revoked)throw Error('revoked');return {userId:owner,deviceId:device};
},backendDirectConversation:async()=>({conversation_id:cid,peer_user_id:peer})};
let retired=false,revoked=false,device='d';
const auth={accessToken:'fixture',_sessionEpoch:2,authSubject:()=>owner,headers:()=>({})};
const context={Supabase:auth,E2EEBackend:backend};
for(const [name,args] of [['outboundFence',[{userId:owner,deviceId:device},{id:owner},cid]],['receiveFence',[{userId:owner,deviceId:device},[]]]]){
 const start=js.indexOf('function '+name+'(');
 const fn=runInNewContext('('+js.slice(start,js.indexOf('\n}',start)+2)+')',context)(auth,cid);
 fn(...args);retired=true;assert.throws(()=>fn(...args),/locked/);retired=false;
}
const i=js.indexOf('  async conversationForSend(');
const send=runInNewContext('({'+js.slice(i,js.indexOf('\n  },',i)+4)+'})',context);
Object.assign(send,backend,{_sendConversationCache:new Map([[cid,{_cached_at:Date.now(),conversation_id:cid}]]),directConversations:async()=>[],getMyGroups:async()=>[]});
await assert.rejects(send.conversationForSend(cid),/not available/);
console.log('PASS send and receive lock rechecks, stale membership cache refused');
globalThis.window=new EventTarget();
globalThis.CONFIG={SUPABASE_URL:'https://fixture.invalid'};
let teardown,requests=0;
const scope=mediaScope(cid,backend,auth,{isChatLocked:()=>false},{add:f=>teardown=f});
const path=peer+'/'+cid+'/'+crypto.randomUUID()+'.bin';
const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
const params={name:'AES-GCM',iv:crypto.getRandomValues(new Uint8Array(12))};
const cipher=await crypto.subtle.encrypt(params,key,new Uint8Array([7]));
globalThis.fetch=async(url,opts)=>{
 requests++;
 assert.equal(url,CONFIG.SUPABASE_URL+'/storage/v1/object/authenticated/encrypted-media/'+path);
 assert.equal(opts.redirect,'error');
 return new Response(cipher);
};
for(const bad of [path.replace(cid,peer),path.replace(peer,crypto.randomUUID()),path+'/../x'])await assert.rejects(scope.download(bad));
await assert.rejects(scope.grant(path,true));
assert.equal(requests,0);
const read=async()=> (await scope.download(path)).arrayBuffer();
const bytes=await read();
assert.deepEqual(new Uint8Array(await scope.decrypt(params,key,bytes)),new Uint8Array([7]));
await assert.rejects(scope.decrypt(params,key,bytes));
const stale=await read();revoked=true;
await assert.rejects(scope.decrypt(params,key,stale),/revoked/);
revoked=false;
const upload=await scope.grant(path.replace(peer,owner),true);device='changed';
await assert.rejects(upload.verify());
const changed=await read();auth._sessionEpoch++;
await assert.rejects(scope.decrypt(params,key,changed));
auth._sessionEpoch--;teardown();await assert.rejects(read());
assert.equal(js.split('protectedMedia.download(').length,9);
assert.equal(js.split('protectedMedia.decrypt(').length,9);
console.log('PASS direct media isolation, path and sender checks, decrypt, one-use buffer, revocation, device replacement, session and teardown');
