export function requireSender(devices,local){
  if(!Array.isArray(devices)||!local?.deviceId||!local.userId||
    !devices.some(d=>d?.device_id===local.deviceId&&d.user_id===local.userId)||
    devices.some(d=>!d?.device_id||!d.user_id)||
    new Set(devices.map(d=>d.device_id)).size!==devices.length)throw Error('Invalid outbound device roster');
}
export function outboundFence(auth){
  const token=auth.accessToken,id=auth.authSubject(),epoch=auth.c9Epoch;
  let device,conversation;
  return (local,me,c)=>{
    if(!token||!id||token!==auth.accessToken||epoch!==auth.c9Epoch||id!==auth.authSubject()||
       me?.id!==id||local?.userId!==id||!local.deviceId||!c||
       (device&&local.deviceId!==device)||(conversation&&c!==conversation))throw Error('Stale send');
    device=local.deviceId;conversation=c;
  };
}
export async function guardedDecode(check,unwrap,open,decode){
  let raw,pt;
  try{
    check();raw=await unwrap();check();
    if(raw.byteLength!==32)throw Error('Invalid message key');
    const key=await crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['decrypt']);
    check();pt=await open(key);check();
    return decode(pt);
  }finally{
    if(raw)new Uint8Array(raw).fill(0);
    if(pt)new Uint8Array(pt).fill(0);
  }
}
export function failedRow(r){
  return {conversation_id:r.conversation_id,client_message_id:r.client_message_id,
    created_at:r.created_at,text:'Unable to decrypt this message',decryptOk:false};
}
export function receiveFence(auth,id){
  const token=auth.accessToken,uid=auth.authSubject(),epoch=auth.c9Epoch;
  let device;
  return (local,rows=[])=>{
    if(!token||!uid||!id||auth.accessToken!==token||auth.c9Epoch!==epoch||
       auth.authSubject()!==uid||local?.userId!==uid||!local.deviceId||
       (device&&device!==local.deviceId)||!Array.isArray(rows)||
       rows.some(r=>r?.conversation_id!==id))throw new Error('Session or conversation changed');
    device=local.deviceId;
  };
}