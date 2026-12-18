// Additional denial gate only. Conversation membership cannot attest a peer key.
export async function checkParticipants(cid,peer,auth,backend,current){
  const check=backend.enrollmentFence(),owner=auth.authSubject();
  let timer;
  const deadline=Date.now()+4000;
  try{
    const [expected,me,row]=await Promise.race([
      Promise.all([peer(),auth.currentAuthUser(),backend.backendDirectConversation(cid)]),
      new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Call check unavailable')),4000)})
    ]);
    function validate(){
      check();
      if(Date.now()>=deadline)throw Error("Call check expired");
      if(!current()||!owner||owner!==auth.authSubject()||me?.id!==owner||
         !cid||row?.conversation_id!==cid||typeof expected!=='string'||!expected||
         expected===owner||row.peer_user_id!==expected||
         (row.conversation_type!=null&&row.conversation_type!=='direct'))
        throw Error('Call participant unavailable');
    }
    validate();
    return validate;
  }finally{clearTimeout(timer)}
}
export function participants(source){
  const start=source.indexOf('  e2eeVoiceCallChannel('),end=source.indexOf('  e2eeGroupCallChannel(',start);
  if(start<0||end<=start)throw Error('Direct scope');
  let block=source.slice(start,end);
  function twice(anchor,body){
    if(block.split(anchor).length!==3)throw Error('Participant anchor mismatch');
    block=block.replaceAll(anchor,()=>body);
  }
  const capture='const stream=await navigator.mediaDevices.getUserMedia(constraints);';
  twice(capture,`const current=()=>!closed&&joined&&generation===mediaGeneration&&id===callId&&lease.valid();
      const confirm=await (${checkParticipants.toString()})(conversationId,resolvePeerUserId,Supabase,E2EEBackend,current);
      confirm();
      ${capture}
      try{confirm()}catch(error){for(const track of stream.getTracks())track.stop();throw error}`);
  const label="const identityLine=peer.verified?`✓ Verified real name: ${peer.verifiedName}`:'Legal name not verified';";
  twice(label,"const identityLine=peer.verified?`Profile name: ${peer.verifiedName} · Caller device unverified`:'Caller device unverified';");
  return source.slice(0,start)+block+source.slice(end);
}
