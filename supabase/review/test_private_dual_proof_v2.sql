-- TEST-only private proof ledger. No API grants, no device activation.
create schema bl_dual_proof_v2;
revoke all on schema bl_dual_proof_v2 from public,anon,authenticated,service_role;
create table bl_dual_proof_v2.challenges(
 id uuid primary key, user_id uuid not null references auth.users(id) on delete cascade,
 session_id uuid not null, request_id uuid not null references public.messaging_device_enrollment_requests(request_id) on delete cascade,
 device_id uuid not null, transcript text not null, expected_tag_hash text not null check(expected_tag_hash ~ '^[a-f0-9]{64}$'),
 issued_at timestamptz not null default clock_timestamp(), expires_at timestamptz not null,
 state text not null default 'PENDING' check(state in ('PENDING','CLAIMED','PROVEN','FAILED')),
 claimed_at timestamptz, finished_at timestamptz,
 check(expires_at>issued_at and expires_at<=issued_at+interval '2 minutes'),
 check((state='PENDING' and claimed_at is null and finished_at is null) or (state='CLAIMED' and claimed_at is not null and finished_at is null) or (state in ('PROVEN','FAILED') and claimed_at is not null and finished_at is not null))
);
alter table bl_dual_proof_v2.challenges enable row level security;
revoke all on bl_dual_proof_v2.challenges from public,anon,authenticated,service_role;
create index on bl_dual_proof_v2.challenges(user_id,issued_at);
create function bl_dual_proof_v2.live_request(u uuid,s uuid,rid uuid)
returns public.messaging_device_enrollment_requests language plpgsql security invoker set search_path='' as $f$
declare r public.messaging_device_enrollment_requests%rowtype;
begin
 perform 1 from auth.sessions sess join auth.users au on au.id=sess.user_id
 where sess.id=s and sess.user_id=u and (sess.not_after is null or sess.not_after>clock_timestamp())
 and not au.is_anonymous and au.deleted_at is null and (au.banned_until is null or au.banned_until<=clock_timestamp())
 for share of sess,au;
 if not found then return null; end if;
 select * into r from public.messaging_device_enrollment_requests where request_id=rid and user_id=u and status='pending' and consumed_at is null and approved_by_device_id is null and expires_at>clock_timestamp() for update;
 if not found then return null; end if;
 if exists(select 1 from public.messaging_devices where id=r.proposed_device_id) then return null; end if;
 return r;
end $f$;
create function bl_dual_proof_v2.issue(u uuid,s uuid,rid uuid,raw_transcript text,tag_hash text)
returns uuid language plpgsql security invoker set search_path='' as $f$
declare r public.messaging_device_enrollment_requests%rowtype; c jsonb; cid uuid; expiry timestamptz; t timestamptz;
begin
 r:=bl_dual_proof_v2.live_request(u,s,rid);
 if r.request_id is null or raw_transcript is null or length(raw_transcript)>4096 or tag_hash is null or tag_hash !~ '^[a-f0-9]{64}$' then raise exception 'PROOF_DENIED'; end if;
 c:=raw_transcript::jsonb; cid:=(c->>'id')::uuid; expiry:=to_timestamp((c->>'expires')::numeric/1000); t:=clock_timestamp();
 if cid is null or expiry is null or expiry<=t or expiry>t+interval '2 minutes' or expiry>r.expires_at
 or c->>'domain' is distinct from 'BHARATHLINK_DUAL_POSSESSION_REVIEW_V2'
 or c->>'userId' is distinct from u::text or c->>'sessionId' is distinct from s::text
 or c->>'requestId' is distinct from rid::text or c->>'deviceId' is distinct from r.proposed_device_id::text
 or c->'ecdhPublic' is distinct from r.proposed_public_key_jwk or c->'signingPublic' is distinct from r.proposed_signing_public_key_jwk
 or bl_enrollment_gate_v1.canonical_public(c->'serverPublic') is distinct from c->'serverPublic'
 or c->>'salt' is null or c->>'salt' !~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
 then raise exception 'PROOF_DENIED'; end if;
 perform pg_advisory_xact_lock(hashtextextended('bl-dual-proof:'||u::text,0));
 if (select count(*) from bl_dual_proof_v2.challenges where user_id=u and issued_at>t-interval '1 minute')>=5 then raise exception 'PROOF_RATE_LIMIT'; end if;
 insert into bl_dual_proof_v2.challenges(id,user_id,session_id,request_id,device_id,transcript,expected_tag_hash,issued_at,expires_at)
 values(cid,u,s,rid,r.proposed_device_id,raw_transcript,tag_hash,t,expiry);
 return cid;
end $f$;
create function bl_dual_proof_v2.claim(u uuid,s uuid,rid uuid,cid uuid)
returns jsonb language plpgsql security invoker set search_path='' as $f$
declare r public.messaging_device_enrollment_requests%rowtype; c bl_dual_proof_v2.challenges%rowtype;
begin
 r:=bl_dual_proof_v2.live_request(u,s,rid); if r.request_id is null then return null; end if;
 update bl_dual_proof_v2.challenges set state='CLAIMED',claimed_at=clock_timestamp()
 where id=cid and user_id=u and session_id=s and request_id=rid and device_id=r.proposed_device_id
 and state='PENDING' and expires_at>clock_timestamp()
 and transcript::jsonb->'ecdhPublic'=r.proposed_public_key_jwk and transcript::jsonb->'signingPublic'=r.proposed_signing_public_key_jwk returning * into c;
 if not found then return null; end if;
 return jsonb_build_object('transcript',c.transcript,'expectedTagHash',c.expected_tag_hash);
end $f$;
-- Trusted verifier must check the ECDSA signature before calling finish; SQL does not verify ECDSA.
-- This private function is not callable by the service or client roles yet.
create function bl_dual_proof_v2.finish(u uuid,s uuid,rid uuid,cid uuid,tag_hash text,transcript_hash text,signature_verified boolean)
returns jsonb language plpgsql security invoker set search_path='' as $f$
declare r public.messaging_device_enrollment_requests%rowtype; c bl_dual_proof_v2.challenges%rowtype;
begin
 r:=bl_dual_proof_v2.live_request(u,s,rid); if r.request_id is null then return null; end if;
 select * into c from bl_dual_proof_v2.challenges where id=cid and user_id=u and session_id=s and request_id=rid and device_id=r.proposed_device_id and state='CLAIMED' for update;
 if not found then return null; end if;
 if c.expires_at<=clock_timestamp() or signature_verified is distinct from true or tag_hash is distinct from c.expected_tag_hash
 or transcript_hash is distinct from encode(extensions.digest(convert_to(c.transcript,'UTF8'),'sha256'),'hex')
 or c.transcript::jsonb->'ecdhPublic' is distinct from r.proposed_public_key_jwk
 or c.transcript::jsonb->'signingPublic' is distinct from r.proposed_signing_public_key_jwk then
 update bl_dual_proof_v2.challenges set state='FAILED',finished_at=clock_timestamp() where id=cid;
 return jsonb_build_object('dualPossessionProven',false,'trustGranted',false);
 end if;
 update bl_dual_proof_v2.challenges set state='PROVEN',finished_at=clock_timestamp() where id=cid;
 return jsonb_build_object('dualPossessionProven',true,'trustGranted',false,'requestId',rid,'deviceId',r.proposed_device_id);
end $f$;
revoke all on all functions in schema bl_dual_proof_v2 from public,anon,authenticated,service_role;
comment on schema bl_dual_proof_v2 is 'TEST private ledger, no grants or trust activation. Cryptographic verifier integration and audit pending.';

-- Rollback regression:
-- begin;
do $t$
declare u uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); other uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); rid uuid; cid uuid:=gen_random_uuid(); raw text; h text; res jsonb; role_name text;
 j jsonb:='{"kty":"EC","crv":"P-256","x":"Ijk1bniaB8jJMEgSG6N0CrNd6VzOu2BUk_Y-0Cz2H7o","y":"06IcUo0QpWzoOxIU8OBdDf0KDrnhmPDlilJ2opy_PFg"}';
 k jsonb:='{"kty":"EC","crv":"P-256","x":"UQNtqX6PRmwzyUGVlVKps9awy7xC1CB0cccIhJYaNVM","y":"O1-QhnNIwoJ9Qgv3YWGZG6S9xCDScWUylyBSTYqtiGI"}';
begin
 insert into auth.users(id) values(u),(v);
 insert into auth.sessions(id,user_id) values(s,u),(other,v);
 insert into public.messaging_device_enrollment_requests(user_id,proposed_device_id,proposed_public_key_jwk,proposed_signing_public_key_jwk,proposed_key_algorithm) values(u,d,j,k,'ECDH-P256') returning request_id into rid;
 raw:=jsonb_build_object('domain','BHARATHLINK_DUAL_POSSESSION_REVIEW_V2','userId',u,'sessionId',s,'requestId',rid,'deviceId',d,'id',cid,'expires',floor(extract(epoch from clock_timestamp()+interval '90 seconds')*1000),'ecdhPublic',j,'signingPublic',k,'serverPublic',j,'salt',repeat('A',43))::text;
 h:=encode(extensions.digest(convert_to(raw,'UTF8'),'sha256'),'hex');
 for role_name in select unnest(array['anon','authenticated','service_role']) loop
 if has_schema_privilege(role_name,'bl_dual_proof_v2','USAGE') or has_function_privilege(role_name,'bl_dual_proof_v2.finish(uuid,uuid,uuid,uuid,text,text,boolean)','EXECUTE') then raise exception 'ACL'; end if; end loop;
 if bl_dual_proof_v2.issue(u,s,rid,raw,repeat('a',64)) is distinct from cid then raise exception 'ISSUE'; end if;
 if bl_dual_proof_v2.claim(u,other,rid,cid) is not null then raise exception 'WRONG_SESSION'; end if;
 if bl_dual_proof_v2.finish(u,s,rid,cid,repeat('a',64),h,true) is not null then raise exception 'UNCLAIMED'; end if;
 if bl_dual_proof_v2.claim(u,s,rid,cid)->>'transcript' is distinct from raw then raise exception 'CLAIM'; end if;
 if bl_dual_proof_v2.claim(u,s,rid,cid) is not null then raise exception 'REPLAY_CLAIM'; end if;
 -- Simulate verifier result, not actual cryptographic proof.
 res:=bl_dual_proof_v2.finish(u,s,rid,cid,repeat('a',64),h,true);
 if res->>'dualPossessionProven' is distinct from 'true' or res->>'trustGranted' is distinct from 'false' then raise exception 'FINISH'; end if;
 if bl_dual_proof_v2.finish(u,s,rid,cid,repeat('a',64),h,true) is not null then raise exception 'REPLAY_FINISH'; end if;
 if exists(select 1 from public.messaging_devices where id=d) or exists(select 1 from public.messaging_device_signing_keys where device_id=d) then raise exception 'FALSE_TRUST'; end if;
 if not exists(select 1 from public.messaging_device_enrollment_requests where request_id=rid and status='pending') then raise exception 'REQUEST_CHANGED'; end if;
end $t$;
-- rollback;
