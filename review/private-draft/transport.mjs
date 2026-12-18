// Local rejection only. JWT decoding cannot grant server or device authorization.
export function callLease(token, base, retire){
  let binding, timer, stopped=false;
  function valid(){
    if(stopped)return false;
    try{
      const c=JSON.parse(atob(token().split('.')[1].replaceAll('-','+').replaceAll('_','/')));
      const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(x);
      const left=c.exp*1000-Date.now();
      if(base!=='https://fsdusofbpwdrdvgexxyw.supabase.co'||c.iss!==base+'/auth/v1'||
         c.aud!=='authenticated'||c.role!=='authenticated'||c.is_anonymous!==false||
         !uuid(c.sub)||!uuid(c.session_id)||!Number.isSafeInteger(c.exp)||left<=0)return false;
      const id=c.sub+'/'+c.session_id;
      if(binding && binding!==id)return false;
      binding=id;
      clearTimeout(timer);
      timer=setTimeout(refresh,Math.min(left,2147483647));
      return true;
    }catch{return false}
  }
  function refresh(){
    if(!stopped&&!valid()){stop();retire()}
  }
  function stop(){stopped=true;clearTimeout(timer)}
  return {valid,refresh,stop};
}
export function patch(source,css){
  const a=source.indexOf("  e2eeVoiceCallChannel(conversationId, peerIdentity="),b=source.indexOf("  e2eeGroupCallChannel(conversationId, media=");
  if(a<0||b<=a)throw Error("Channel boundaries");
  const original=source;source=original.slice(a,b);
  function twice(before,after){
    if(source.split(before).length!==3)throw Error('Unexpected channel count '+before);
    source=source.replaceAll(before,()=>after);
  }
  twice('let mediaGeneration=0;', 'let mediaGeneration=0;const lease=('+callLease.toString()+')(()=>Supabase.accessToken,CONFIG.SUPABASE_URL,()=>api.close());');
  twice('if(closed||!joined||!id||!Supabase.accessToken)', 'if(closed||!joined||!id||!Supabase.accessToken||!lease.valid())');
  twice('generation!==mediaGeneration||id!==callId','generation!==mediaGeneration||id!==callId||!lease.valid()');
  twice('forcedTopic=topic)=>{if(!ws||ws.readyState!==1)return false;', 'forcedTopic=topic)=>{if(!ws||ws.readyState!==1||!lease.valid())return false;');
  twice('const handle=async(event,payload)=>{const cid=payload?.call_id;', 'const handle=async(event,payload)=>{if(!lease.valid())return;const cid=payload?.call_id;');
  twice('offToken=Supabase.onTokenChanged(t=>{try{if(ws&&ws.readyState===1&&joined)', 'offToken=Supabase.onTokenChanged(t=>{lease.refresh();try{if(!closed&&ws&&ws.readyState===1&&joined)');
  twice("close(){window.removeEventListener('bl-owner-change',retire);","close(){lease.stop();document.removeEventListener('visibilitychange',lease.refresh);window.removeEventListener('bl-owner-change',retire);");
  twice("window.addEventListener('pagehide',retire);return api;", "window.addEventListener('pagehide',retire);document.addEventListener('visibilitychange',lease.refresh);lease.refresh();return api;");
  source=original.slice(0,a)+source+original.slice(b);
  // A status-only inspection must not fetch a signing challenge.
  const gate='if(local&&trust.verifiedSigningDeviceCount>0&&registered){';
  if(source.split(gate).length!==2)throw Error('Enrollment challenge boundary');
  source=source.replace(gate,"if(local&&trust.verifiedSigningDeviceCount>0&&registered&&trust.statusOnly===false&&trust.deviceApprovalEnabled===true&&trust.releaseState==='ENABLED'){");
  const mark="const mailAiActions=h('div',{style:";
  if(source.split(mark).length!==2)throw Error("Summary controls");
  source=source.replace(mark,"const mailAiActions=h('div',{class:'bl-local-summary',style:");
  return source.replace("</head>",()=>"<style>"+css+"</style></head>");
}
