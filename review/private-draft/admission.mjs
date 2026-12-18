import {acceptFrame} from './secure-core.mjs';

// One admission map per socket. A requested join is not an acknowledged join.
export function hubGate(hub,socket,auth,accept){
  const admitted=new Map(),owner=auth.authSubject(),epoch=auth._sessionEpoch;
  return m=>{
    if(!m||!owner||hub.closed||hub.ws!==socket||socket.readyState!==1||
       !auth.accessToken||auth.authSubject()!==owner||auth._sessionEpoch!==epoch||
       !(auth.tokenExpMs()>Date.now())||hub._locked())return;
    const topic=m.topic,ref=hub.joinRefs.get(topic),meta=hub.topicMeta.get(topic);
    if(!meta||!ref||(m.join_ref!=null&&m.join_ref!==ref))return;
    if(m.event==='phx_close'||m.event==='phx_error'){admitted.delete(topic);return}
    if(!accept(m,topic,ref,admitted.get(topic)===ref))return;
    if(m.event==='phx_reply'){
      if(m.payload?.status==='ok')admitted.set(topic,ref);
      else admitted.delete(topic);
      return;
    }
    const event=m.payload.event;
    if(!event.startsWith(meta.kind==='voice'?'call_':'video_'))return;
    hub._onSignal(meta,event,m.payload.payload);
  };
}

export function admission(source){
  function swap(a,b){
    if(source.split(a).length!==2)throw Error('unexpected admission anchor '+a.slice(0,60));
    source=source.replace(a,()=>b);
  }
  function span(a,b,s){
    const i=source.indexOf(a),j=source.indexOf(b,i+a.length);
    if(i<0||j<=i||j-i>2500)throw Error(a);
    swap(source.slice(i,j),s);
  }
  const start=source.indexOf('const GlobalIncomingCallHub={');
  if(start<0)throw Error('hub missing');
  const prefix=source.slice(0,start);
  source=source.slice(start);
  swap('        await Supabase.currentAuthUser();\n        const u=',`        const before=Supabase._sessionEpoch;
        const me=await Supabase.currentAuthUser();
        if(this.closed||before!==Supabase._sessionEpoch||!me?.id||me.id!==Supabase.authSubject()||this._locked())return false;
        const u=`);
  swap('        this.ws=sock;',`        this.ws=sock;
        const admit=(${hubGate.toString()})(this,sock,Supabase,(${acceptFrame.toString()}));`);
  swap('          const meta=this.topicMeta.get(m.topic);',`          if(!m)return;
          admit(m);`);
  swap("          if(meta&&m.event==='broadcast')this._onSignal(meta,m.payload?.event,m.payload?.payload||{});",'');
  swap('    let convs=[];try{convs=await E2EEBackend.directConversations();}catch(_){return;}',`    const socket=this.ws,epoch=Supabase._sessionEpoch;
    let convs=[];try{convs=await E2EEBackend.directConversations();}catch(_){return;}
    if(socket!==this.ws||epoch!==Supabase._sessionEpoch||this.closed||this._locked())return;
    const current=new Set(convs.map(c=>c.conversation_id));
    for(const [topic,meta] of this.topicMeta)if(!current.has(meta.cid)){
      this.joinRefs.delete(topic);this.topicMeta.delete(topic);
      this.pending.delete(this._key(meta.cid,meta.kind));
    }`);
  // Reloaded SDP lacks a current authenticated channel. Use fresh offers/probes.
  span('      try{sessionStorage.setItem(`bl_pending_call_offer_', '    }\n    if(!state||state.callId','');
  span('    const recover=(key,manager)=>{','    // Chat routes construct idle managers.','');
  swap('recover(key,manager);this._drain(key);','this._drain(key);');
  swap('state={callId:cid,queue:[],manager:null}', 'state={callId:cid,queue:[],manager:null,deadline:Date.now()+65000}');
  swap('    if(!state||state.callId!==cid)return null;', '    if(!state||state.callId!==cid||!(state.deadline>Date.now()))return null;');
  swap('  _drain(key){',`  _drain(key){
    if(this._locked()||!(Supabase.tokenExpMs()>Date.now())||!(this.pending.get(key)?.deadline>Date.now())){
      this.pending.delete(key);return;
    }`);
  swap('// V36EV: hub token propagation', "window.addEventListener('bl-owner-change',()=>GlobalIncomingCallHub.stop());\n// V36EV: hub token propagation");
  swap('    if(state.manager?.inject){','    if(state.manager?.inject&&state.manager.ready?.()){');
  swap('      if(this.managers.get(key)!==manager||this.pending.get(key)!==state)return;',`      if(this.managers.get(key)!==manager||this.pending.get(key)!==state)return;
      if(this._locked()||!(Supabase.tokenExpMs()>Date.now())||!(state.deadline>Date.now())){
        this.pending.delete(key);return;
      }`);
  swap("this.joinRefs.delete(m.topic);BLCallTrace", "this.pending.delete(this._key(this.topicMeta.get(m.topic)?.cid,this.topicMeta.get(m.topic)?.kind));this.joinRefs.delete(m.topic);BLCallTrace");
  const hubEnd=source.indexOf('// V36EV: hub token propagation');
  source=prefix+source.slice(0,hubEnd).replaceAll('this.joinRefs.clear();this.topicMeta.clear();','this.pending.clear();this.joinRefs.clear();this.topicMeta.clear();')+source.slice(hubEnd);
  // Avoid plaintext display on stale membership. Reopen through the existing
  // bounded cold reader, leaving persisted encrypted messages untouched.
  span('    // V61A: warm SPA reopen cache.', '    const directSessionCacheKey=', '    // Reopen only through the authorized bounded reader.\n');
  span('    const cachedDirectSession=Views._directChatSessionCache.get(', '    /* ---- Encrypted Storage audio/video', '');
  span('      const liveOwner=String(Supabase.authSubject()', '    });\n    loadOlderDirect=', '');
  span('      const warm=!!(bound&&currentUserId&&allRows.length);','        await render();\n        scrollDirectToLatestAfterInitialPaint();','');
  swap('        await resolveAssistantJump();\n      }\n    })().catch(()=>{});},0);setTimeout(refreshBlockState','        await resolveAssistantJump();\n    })().catch(()=>{});},0);setTimeout(refreshBlockState');
  swap('    c9guard(local);return out;', '    c9guard(local);c9guard(await this.activate());return out;');
  swap('c9guard(__v7local,__v7out);if(bound.conversation_id!==c9id)', 'c9guard(__v7local,__v7out);c9guard(await E2EEBackend.activate());if(bound.conversation_id!==c9id)');
  swap('Supabase.tokenExpMs(token)<=Date.now()||','!Number.isSafeInteger(Supabase.tokenExpMs(token))||Supabase.tokenExpMs(token)<=Date.now()||');
  swap('if(!local||local.userId!==owner||!local.privateKey||!local.deviceId)',`if(!local||local.userId!==owner||!local.deviceId||
       !(local.privateKey instanceof CryptoKey)||local.privateKey.type!=='private'||
       local.privateKey.algorithm.name!=='ECDH'||local.privateKey.algorithm.namedCurve!=='P-256'||
       !local.privateKey.usages.includes('deriveBits'))`);
  return source;
}
