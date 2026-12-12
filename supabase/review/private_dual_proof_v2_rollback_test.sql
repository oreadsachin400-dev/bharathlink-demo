-- TEST only; no real cryptographic verification in SQL fixtures.
begin;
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

rollback;
