-- REVIEW ONLY. Apply only in rollback TEST with legacy-session-guard.sql.
CREATE OR REPLACE FUNCTION public.bl_legacy_v2_lookup(u uuid, s uuid, did uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare d public.messaging_devices%rowtype;
begin
if not bl_legacy_continuity_v2.session_live_review(u,s) then return null; end if;
select * into d from public.messaging_devices where id=did and user_id=u and revoked_at is null;
if not found or exists(select 1 from public.messaging_device_signing_keys where device_id=did and user_id=u) then return null; end if;
return pg_catalog.jsonb_build_object('deviceId',d.id,'ecdhPublic',bl_enrollment_gate_v1.canonical_public(d.public_key_jwk));
end $function$;

CREATE OR REPLACE FUNCTION bl_legacy_continuity_v2.claim(u uuid, s uuid, cid uuid, did uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare c bl_legacy_continuity_v2.challenges%rowtype;
begin
if bl_legacy_continuity_v2.session_live_review(u,s) is not true then return null; end if;
update bl_legacy_continuity_v2.challenges x set state='CLAIMED' where x.id=cid and x.user_id=u and x.session_id=s and x.device_id=did and x.state='PENDING' and x.expires_at>pg_catalog.clock_timestamp() and exists(select 1 from public.messaging_devices d where d.id=x.device_id and d.user_id=u and d.revoked_at is null) returning * into c;
if not found then return null; end if;
return pg_catalog.jsonb_build_object('transcript',c.transcript,'expectedTagHash',c.expected_tag_hash,'trustGranted',false);
end $function$;

CREATE OR REPLACE FUNCTION bl_legacy_continuity_v2.finish(u uuid, s uuid, cid uuid, did uuid, tag_hash text, transcript_hash text, signature_verified boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare c bl_legacy_continuity_v2.challenges%rowtype; d public.messaging_devices%rowtype;
begin
if bl_legacy_continuity_v2.session_live_review(u,s) is not true then return null; end if;
select * into c from bl_legacy_continuity_v2.challenges where id=cid and user_id=u and session_id=s and device_id=did and state='CLAIMED' for update;
if not found then return null; end if;
select * into d from public.messaging_devices where id=c.device_id and user_id=u and revoked_at is null for update;
if not found or c.expires_at<=pg_catalog.clock_timestamp() or signature_verified is distinct from true or tag_hash is distinct from c.expected_tag_hash or transcript_hash is distinct from pg_catalog.encode(extensions.digest(pg_catalog.convert_to(c.transcript,'UTF8'),'sha256'),'hex') or c.transcript::jsonb->'ecdhPublic' is distinct from bl_enrollment_gate_v1.canonical_public(d.public_key_jwk) or exists(select 1 from public.messaging_device_signing_keys where device_id=c.device_id and user_id=u) then
update bl_legacy_continuity_v2.challenges set state='FAILED' where id=cid;
return pg_catalog.jsonb_build_object('continuityProven',false,'trustGranted',false);
end if;
update bl_legacy_continuity_v2.challenges set state='PROVEN' where id=cid;
return pg_catalog.jsonb_build_object('continuityProven',true,'trustGranted',false,'deviceId',c.device_id);
end $function$;

CREATE OR REPLACE FUNCTION bl_legacy_continuity_v2.issue(u uuid, s uuid, did uuid, cid uuid, raw_transcript text, tag_hash text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare d public.messaging_devices%rowtype; t jsonb; now_at timestamptz; expiry timestamptz;
begin
if bl_legacy_continuity_v2.session_live_review(u,s) is not true then return null; end if;
select * into d from public.messaging_devices where id=did and user_id=u and revoked_at is null for update;
if not found or exists(select 1 from public.messaging_device_signing_keys where device_id=did and user_id=u) then return null; end if;
if raw_transcript is null or length(raw_transcript)>4096 or tag_hash is null or tag_hash !~ '^[a-f0-9]{64}$' or cid is null then return null; end if;
t:=raw_transcript::jsonb; now_at:=pg_catalog.clock_timestamp(); expiry:=pg_catalog.to_timestamp((t->>'expires')::numeric/1000);
if expiry is null or expiry<=now_at or expiry>now_at+interval '2 minutes' or t->>'domain' is distinct from 'BHARATHLINK_LEGACY_CONTINUITY_V2' or t->>'id' is distinct from cid::text or t->>'userId' is distinct from u::text or t->>'sessionId' is distinct from s::text or t->>'deviceId' is distinct from did::text or t->'ecdhPublic' is distinct from bl_enrollment_gate_v1.canonical_public(d.public_key_jwk) or t->'signingPublic' is null or bl_enrollment_gate_v1.canonical_public(t->'signingPublic') is distinct from t->'signingPublic' or t->'serverPublic' is null or bl_enrollment_gate_v1.canonical_public(t->'serverPublic') is distinct from t->'serverPublic' or t->>'salt' is null or t->>'salt' !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' then return null; end if;
perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('bl-legacy-v2:'||u::text,0));
if (select count(*) from bl_legacy_continuity_v2.challenges where user_id=u and issued_at>now_at-interval '1 minute')>=5 then return null; end if;
insert into bl_legacy_continuity_v2.challenges(id,user_id,session_id,device_id,transcript,expected_tag_hash,issued_at,expires_at) values(cid,u,s,did,raw_transcript,tag_hash,now_at,expiry);
return cid;
end $function$;
