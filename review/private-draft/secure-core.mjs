// Deny-only checks. These cannot establish identity or enrol a device.
export function acceptFrame(m,topic,ref,joined){
  if(!m||m.topic!==topic||!ref||typeof ref!=='string')return false;
  if(m.join_ref!=null&&m.join_ref!==ref)return false;
  if(m.event==='phx_reply')return m.ref===ref;
  return joined===true && m.event==='broadcast' && typeof m.payload?.event==='string' &&
    typeof m.payload?.payload?.call_id==='string' &&
    /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(m.payload.payload.call_id);
}
export async function publicPair(a,b){
  // Snapshot the submitted public points before any asynchronous validation.
  const keys=[a,b].map((j,i)=>{
    if(('use' in j&&j.use!==(i?'sig':'enc'))||('alg' in j&&j.alg!==(i?'ES256':'ECDH-ES')))throw Error('Wrong key purpose');
    const {x,y,kty,crv}=j;
    if(kty!=='EC'||crv!=='P-256'||'d' in j)throw Error('Public points required');
    for(const v of [x,y]){
      if(typeof v!=='string'||!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v))throw Error('Invalid coordinate');
    }
    return Object.freeze({kty,crv,x,y});
  });
  if(keys[0].x===keys[1].x)throw Error('Independent keys required');
  await Promise.all(keys.map((k,i)=>crypto.subtle.importKey('jwk',k,
    {name:i?'ECDSA':'ECDH',namedCurve:'P-256'},false,i?['verify']:[])));
  return keys;
}
export function mediaScope(cid,backend,auth,locks,lifecycle){
  const owner=auth.authSubject(),epoch=auth._sessionEpoch;
  const pending=new WeakMap();
  const ctl=new AbortController();
  const close=()=>ctl.abort();
  window.addEventListener('bl-owner-change',close,{signal:ctl.signal});
  window.addEventListener('pagehide',close,{signal:ctl.signal});
  lifecycle.add(close);
  const deny=()=>{throw Error('Protected media unavailable')};
  const live=()=>{
    if(!owner||!cid||ctl.signal.aborted||auth.authSubject()!==owner||auth._sessionEpoch!==epoch||
       (locks.isChatLocked(cid)&&!locks.isChatUnlocked(cid)))deny();
  };
  async function grant(path,upload){
    live();
    const uuid='[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}';
    if(typeof path!=='string'||!new RegExp('^'+uuid+'/'+uuid+'/'+uuid+'\\.bin$','i').test(path))deny();
    const [sender,conversation]=path.split('/');
    if(conversation!==cid||(upload&&sender!==owner))deny();
    const check=backend.enrollmentFence();
    let device;
    const verify=async()=>{
      live();check();
      const local=await backend.activate();
      live();check();
      if(!local?.deviceId||local.userId!==owner||(device&&device!==local.deviceId))deny();
      device=local.deviceId;
      const conv=await backend.backendDirectConversation(cid);
      live();check();
      if(conv?.conversation_id!==cid||!conv.peer_user_id||(sender!==owner&&sender!==conv.peer_user_id))deny();
    };
    await verify();
    return {verify,current(){live();check()}};
  }
  async function download(path){
    const g=await grant(path,false);
    g.current();
    const response=await fetch(CONFIG.SUPABASE_URL+'/storage/v1/object/authenticated/encrypted-media/'+path,{
      headers:auth.headers({'Content-Type':'application/octet-stream'}),redirect:'error',cache:'no-store',signal:ctl.signal});
    g.current();
    if(!response.ok)deny();
    const bytes=await response.arrayBuffer();
    g.current();
    pending.set(bytes,g);
    return {ok:true,arrayBuffer:async()=>bytes};
  }
  async function decrypt(params,key,bytes){
    const g=pending.get(bytes);
    pending.delete(bytes);
    if(!g)deny();
    g.current();
    const plain=await crypto.subtle.decrypt(params,key,bytes);
    try{await g.verify();g.current();return plain}
    catch(e){new Uint8Array(plain).fill(0);throw e}
  }
  return {download,decrypt,grant};
}
export function secureCore(html){
  function replace(a,b,n=1){
    if(html.split(a).length!==n+1)throw Error('unexpected anchor '+a.slice(0,80));
    html=html.replaceAll(a,()=>b);
  }
  const keyCheck='    const check=this.enrollmentFence();\n    const trust=await this.enrollmentTrust();check();';
  replace(keyCheck,'    const check=this.enrollmentFence();\n    [encryptionPublicJwk,signingPublicJwk]=await ('+publicPair.toString()+')(encryptionPublicJwk,signingPublicJwk);check();\n    const trust=await this.enrollmentTrust();check();');
  for(const name of ['outboundFence(auth)','receiveFence(auth,id)']){
    const signature='function '+name+'{';
    replace(signature,signature+'\n  const sessionCheck=E2EEBackend.enrollmentFence();');
  }
  for(const args of ['local,me,c','local,rows=[]']){
    const opening='return ('+args+')=>{';
    replace(opening,opening+'sessionCheck();');
  }
  // Membership is authorization-sensitive. Never reuse a previous session's send decision.
  replace('    const cached=this._sendConversationCache.get(conversationId);\n    if(cached&&Date.now()-cached._cached_at<60000)return cached;', '    const check=this.enrollmentFence();');
  replace('    if(direct){this.rememberConversationForSend(direct);return direct;}','    check();if(direct)return direct;');
  replace('    if(group){const conv={conversation_id:group.conversation_id,conversation_type:\'group\'','    check();if(group){const conv={conversation_id:group.conversation_id,conversation_type:\'group\'');
  replace('    let mediaGeneration=0;const lease=', '    const acceptFrame='+acceptFrame.toString()+';let mediaGeneration=0;const lease=',2);
  replace("if(m.topic===topic&&m.event==='phx_reply'){if(m.ref===joinRef){if(m.payload?.status==='ok'){joined=true;rejoinFailures=0;",
    "if(!m||closed||!lease.valid())return;if(m.topic===topic&&m.event==='phx_reply'){if(acceptFrame(m,topic,joinRef,joined)){if(m.payload?.status==='ok'){joined=true;rejoinFailures=0;",2);
  replace("if(m.topic===topic&&m.event==='broadcast'){handle(m.payload?.event,m.payload?.payload||{});",
    "if(m.event==='broadcast'&&acceptFrame(m,topic,joinRef,joined)){handle(m.payload.event,m.payload.payload);",2);
  // Drop stale refs before a new socket opens.
  replace('ws=sock;joined=false;\n      sock.onopen=async()=>{if(ws!==sock||closed)return;BLRealtimeHealth.mark(sock);',
    'ws=sock;joined=false;joinRef=null;\n      sock.onopen=async()=>{if(ws!==sock||closed)return;BLRealtimeHealth.mark(sock);',2);
  const start=html.indexOf('  e2eeChat(conversationId) {'),end=html.indexOf('  /* ----- BharathMail -----',start);
  if(start<0||end<=start)throw Error('Chat scope');
  const before=html.slice(0,start),after=html.slice(end);
  html=html.slice(start,end);
  replace("    const list=h('div',{class:'messages'", "    const protectedMedia=("+mediaScope.toString()+")(conversationId,E2EEBackend,Supabase,LockSecurity,Lifecycle);\n    const list=h('div',{class:'messages'");
  for(const [key,n] of [['media',5],['message.video',1],['m.document',1],['m.photo',1]]){
    replace("fetch(`\${CONFIG.SUPABASE_URL}/storage/v1/object/authenticated/encrypted-media/\${"+key+".storage_path}`,{headers:Supabase.headers({'Content-Type':'application/octet-stream'})})",
      'protectedMedia.download('+key+'.storage_path)',n);
    const suffix="({name:'AES-GCM',iv:E2EEBackend.unb64("+key+".iv_b64)}";
    replace('crypto.subtle.decrypt'+suffix,'protectedMedia.decrypt'+suffix,n);
  }
  const post='const res=await fetch(`\${CONFIG.SUPABASE_URL}/storage/v1/object/encrypted-media/\${path}`,{method:';
  replace(post,'const grant=await protectedMedia.grant(path,true);grant.current();'+post.replace('{method:',"{redirect:'error',method:"));
  const bind='await E2EEBackend.registerUploadedEncryptedMedia(path,bound.conversation_id);';
  replace(bind,'await grant.verify();grant.current();'+bind+'grant.current();');
  return before+html+after;
}
