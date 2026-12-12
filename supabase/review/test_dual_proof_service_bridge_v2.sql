-- TEST only: restricted verifier bridge. Never grants trusted-device status.
create schema bl_dual_bridge_v2;
revoke all on schema bl_dual_bridge_v2 from public,anon,authenticated,service_role;
grant usage on schema bl_dual_bridge_v2 to service_role;
create function bl_dual_bridge_v2.dispatch(op text,u uuid,s uuid,rid uuid,cid uuid default null,raw_transcript text default null,tag_hash text default null,transcript_hash text default null,signature_verified boolean default null)
returns jsonb language plpgsql security definer set search_path='' as $f$
declare r public.messaging_device_enrollment_requests%rowtype;
begin
 if auth.jwt()->>'role' is distinct from 'service_role' then raise exception 'VERIFIER_REQUIRED' using errcode='42501'; end if;
 if op='lookup' then
  r:=bl_dual_proof_v2.live_request(u,s,rid);
  if r.request_id is null then return null; end if;
  return jsonb_build_object('deviceId',r.proposed_device_id,'ecdhPublic',r.proposed_public_key_jwk,'signingPublic',r.proposed_signing_public_key_jwk,'expiresAt',floor(extract(epoch from r.expires_at)*1000));
 elsif op='issue' then return to_jsonb(bl_dual_proof_v2.issue(u,s,rid,raw_transcript,tag_hash));
 elsif op='claim' then return bl_dual_proof_v2.claim(u,s,rid,cid);
 elsif op='finish' then return bl_dual_proof_v2.finish(u,s,rid,cid,tag_hash,transcript_hash,signature_verified);
 end if;
 raise exception 'INVALID_OPERATION';
end $f$;
revoke all on function bl_dual_bridge_v2.dispatch(text,uuid,uuid,uuid,uuid,text,text,text,boolean) from public,anon,authenticated,service_role;
grant execute on function bl_dual_bridge_v2.dispatch(text,uuid,uuid,uuid,uuid,text,text,text,boolean) to service_role;
create function public.bl_dual_v2_lookup(u uuid,s uuid,rid uuid)
returns jsonb language sql security invoker set search_path='' as $f$ select bl_dual_bridge_v2.dispatch('lookup',u,s,rid); $f$;
create function public.bl_dual_v2_issue(u uuid,s uuid,rid uuid,raw_transcript text,tag_hash text)
returns uuid language sql security invoker set search_path='' as $f$ select (bl_dual_bridge_v2.dispatch('issue',u,s,rid,null,raw_transcript,tag_hash)#>>'{}')::uuid; $f$;
create function public.bl_dual_v2_claim(u uuid,s uuid,rid uuid,cid uuid)
returns jsonb language sql security invoker set search_path='' as $f$ select bl_dual_bridge_v2.dispatch('claim',u,s,rid,cid); $f$;
create function public.bl_dual_v2_finish(u uuid,s uuid,rid uuid,cid uuid,tag_hash text,transcript_hash text,signature_verified boolean)
returns jsonb language sql security invoker set search_path='' as $f$ select bl_dual_bridge_v2.dispatch('finish',u,s,rid,cid,null,tag_hash,transcript_hash,signature_verified); $f$;
revoke all on function public.bl_dual_v2_lookup(uuid,uuid,uuid),public.bl_dual_v2_issue(uuid,uuid,uuid,text,text),public.bl_dual_v2_claim(uuid,uuid,uuid,uuid),public.bl_dual_v2_finish(uuid,uuid,uuid,uuid,text,text,boolean) from public,anon,authenticated,service_role;
grant execute on function public.bl_dual_v2_lookup(uuid,uuid,uuid),public.bl_dual_v2_issue(uuid,uuid,uuid,text,text),public.bl_dual_v2_claim(uuid,uuid,uuid,uuid),public.bl_dual_v2_finish(uuid,uuid,uuid,uuid,text,text,boolean) to service_role;
comment on schema bl_dual_bridge_v2 is 'TEST trusted verifier boundary only. Service role is privileged. No activation or recovery. Edge release requires separate review.';