// Adapter contract for review. Only server code may receive the privileged RPC callback.
export function makeLedger(rpc){
 const ids=x=>({u:x.userId,s:x.sessionId,rid:x.requestId});
 return {
  lookup:x=>rpc('bl_dual_v2_lookup',ids(x)),
  issue:x=>rpc('bl_dual_v2_issue',{...ids(x),raw_transcript:x.transcript,tag_hash:x.tagHash}),
  claim:x=>rpc('bl_dual_v2_claim',{...ids(x),cid:x.id}),
  finish:x=>rpc('bl_dual_v2_finish',{...ids(x),cid:x.id,tag_hash:x.tagHash,transcript_hash:x.transcriptHash,signature_verified:x.signatureVerified})
 };
}
