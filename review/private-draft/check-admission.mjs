import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
const code=readFileSync(process.argv[2],'utf8').split('<script>')[1].split('</script>')[0];
const section=(a,b)=>{const i=code.indexOf(a),j=code.indexOf(b,i);assert(i>=0&&j>i);return code.slice(i,j)};
const hubCode=section('const GlobalIncomingCallHub={',"window.addEventListener('bl-owner-change',()=>GlobalIncomingCallHub.stop()");
const id=crypto.randomUUID(),cid=crypto.randomUUID(),local={userId:id,deviceId:'one'};
let expired=false,locked=false,timer;
const auth={accessToken:'fixture',_sessionEpoch:4,authSubject:()=>id,currentAuthUser:async()=>({id}),tokenExpMs:()=>expired?0:Date.now()+90000};
const ctx={Supabase:auth,CONFIG:{SUPABASE_URL:'https://fixture.invalid'},URL,
 WebSocket:class{readyState=1;send(){} close(){}},BLRealtimeHealth:{mark(){}},BLCallTrace:{add(){}},
 LockSecurity:{appLockEnabled:()=>locked,_appUnlocked:false},ActiveCallNavigation:{active:()=>false},
 setTimeout:fn=>timer=fn,clearTimeout(){},clearInterval(){},E2EEBackend:{directConversations:async()=>[]}};
const hub=runInNewContext(hubCode+';GlobalIncomingCallHub',ctx);
assert(await hub.ensureStarted());
let received=0;
hub._onSignal=()=>received++;
for(const kind of ['voice','video']){
 const prefix=kind==='voice'?'call':'video',topic='realtime:bl-'+prefix+'-'+cid;
 const meta={cid,kind};
 hub._join(topic,meta);
 const ref=hub.joinRefs.get(topic);
 const send=m=>hub.ws.onmessage({data:JSON.stringify({topic,...m})});
 const offer={event:'broadcast',payload:{event:prefix+'_offer',payload:{call_id:id}}};
 const before=received;
 send(offer);assert.equal(received,before);
 send({event:'phx_reply',ref:'bad',payload:{status:'ok'}});send(offer);assert.equal(received,before);
 send({event:'phx_reply',ref,payload:{status:'ok'}});send(offer);assert.equal(received,before+1);
 locked=true;send(offer);locked=false;
 expired=true;send(offer);expired=false;
 send({...offer,join_ref:'stale'});
 send({...offer,payload:{event:prefix==='call'?'video_offer':'call_offer',payload:{call_id:id}}});
 assert.equal(received,before+1);
 const key=hub._key(cid,kind);
 let ready=false;
 hub.managers.set(key,{ready:()=>ready,inject(){throw Error('unexpected')}});
 const state=hub._queue(meta,prefix+'_offer',offer.payload.payload);
 hub._drain(key);assert.equal(state.queue.length,1);
 ready=true;locked=true;timer();locked=false;
 assert(!hub.pending.has(key));assert.equal(state.queue.length,1);
 await hub.refreshTopics(true);send(offer);assert.equal(received,before+1);
 hub._join(topic,meta);send(offer);assert.equal(received,before+1);
}
console.log('PASS real hub handlers in isolated VM: voice/video join, topic mode, expiry, lock, queued lock, removal, rejoin');
const backend={enrollmentFence:()=>()=>{},rpc:async()=>[]};
const reader=runInNewContext(section('function receiveFence(auth,id){','\n}')+'\n}\n({'+section('  async receiveV2(', '\n  }\n};')+'\n}})',{E2EEBackend:backend,Supabase:auth});
for(const change of ['replace','revoke','active']){
 let calls=0;
 backend.activate=async()=>{
  if(++calls===1)return local;
  if(change==='revoke')throw Error('inactive');
  return change==='active'?local:{...local,deviceId:'two'};
 };
 const result=reader.receiveV2.call(backend,cid);
 if(change==='active')assert.equal((await result).length,0);
 else await assert.rejects(result,change==='revoke'?/inactive/:/changed/);
 assert.equal(calls,2);
}
assert(code.includes('c9guard(await E2EEBackend.activate());if(bound.conversation_id!==c9id)'));
assert(!code.includes('cachedDirectSession.rows'));
assert(!code.includes('sessionStorage.getItem(`bl_pending_call_offer_'));
console.log('PASS bounded empty-page release gate: replacement, revocation, unchanged device. Inline gate and no prepaint/reloaded SDP verified statically.');
