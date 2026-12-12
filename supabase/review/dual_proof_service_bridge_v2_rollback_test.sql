begin;
do $t$
declare u uuid:=gen_random_uuid(); v uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); other uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); rid uuid; cid uuid:=gen_random_uuid(); raw text; h text; res jsonb; f text; role_name text;
 j jsonb:='{"kty":"EC","crv":"P-256","x":"Ijk1bniaB8jJMEgSG6N0CrNd6VzOu2BUk_Y-0Cz2H7o","y":"06IcUo0QpWzoOxIU8OBdDf0KDrnhmPDlilJ2opy_PFg"}';
 k jsonb:='{"kty":"EC","crv":"P-256","x":"UQNtqX6PRmwzyUGVlVKps9awy7xC1CB0cccIhJYaNVM","y":"O1-QhnNIwoJ9Qgv3YWGZG6S9xCDScWUylyBSTYqtiGI"}';
begin
 insert into auth.users(id) values(u),(v);
 insert into auth.sessions(id,user_id) values(s,u),(other,v);
 insert into public.messaging_device_enrollment_requests(user_id,proposed_device_id,proposed_public_key_jwk,proposed_signing_public_key_jwk,proposed_key_algorithm) values(u,d,j,k,'ECDH-P256') returning request_id into rid;
 raw:=jsonb_build_object('domain','BHARATHLINK_DUAL_POSSESSION_REVIEW_V2','userId',u,'sessionId',s,'requestId',rid,'deviceId',d,'id',cid,'expires',floor(extract(epoch from clock_timestamp()+interval '90 seconds')*1000),'ecdhPublic',j,'signingPublic',k,'serverPublic',j,'salt',repeat('A',43))::text;
 h:=encode(extensions.digest(convert_to(raw,'UTF8'),'sha256'),'hex');
 for f in select unnest(array['public.bl_dual_v2_lookup(uuid,uuid,uuid)','public.bl_dual_v2_issue(uuid,uuid,uuid,text,text)','public.bl_dual_v2_claim(uuid,uuid,uuid,uuid)','public.bl_dual_v2_finish(uuid,uuid,uuid,uuid,text,text,boolean)']) loop
  if has_function_privilege('anon',f,'EXECUTE') or has_function_privilege('authenticated',f,'EXECUTE') or not has_function_privilege('service_role',f,'EXECUTE') then raise exception 'ACL'; end if;
 end loop;
 if has_schema_privilege('service_role','bl_dual_proof_v2','USAGE') then raise exception 'DIRECT_LEDGER_ACCESS'; end if;
 execute 'set local role service_role';
 perform set_config('request.jwt.claims','{"role":"authenticated"}',true);
 begin perform public.bl_dual_v2_lookup(u,s,rid); raise exception 'UNEXPECTED'; exception when insufficient_privilege then if sqlerrm<>'VERIFIER_REQUIRED' then raise; end if; end;
 perform set_config('request.jwt.claims','{"role":"service_role"}',true);
 if public.bl_dual_v2_lookup(u,other,rid) is not null then raise exception 'WRONG_SESSION'; end if;
 if public.bl_dual_v2_lookup(u,s,rid)->>'deviceId' is distinct from d::text then raise exception 'LOOKUP'; end if;
 if public.bl_dual_v2_issue(u,s,rid,raw,repeat('a',64)) is distinct from cid then raise exception 'ISSUE'; end if;
 if public.bl_dual_v2_claim(u,other,rid,cid) is not null then raise exception 'WRONG_CLAIM'; end if;
 if public.bl_dual_v2_claim(u,s,rid,cid)->>'transcript' is distinct from raw then raise exception 'CLAIM'; end if;
 if public.bl_dual_v2_claim(u,s,rid,cid) is not null then raise exception 'REPLAY'; end if;
 -- Simulated verified crypto outcome. This SQL does not perform cryptographic verification.
 res:=public.bl_dual_v2_finish(u,s,rid,cid,repeat('a',64),h,true);
 if res->>'dualPossessionProven' is distinct from 'true' or res->>'trustGranted' is distinct from 'false' then raise exception 'FINISH'; end if;
 if public.bl_dual_v2_finish(u,s,rid,cid,repeat('a',64),h,true) is not null then raise exception 'REPLAY_FINISH'; end if;
 execute 'reset role';
 if exists(select 1 from public.messaging_devices where id=d) or exists(select 1 from public.messaging_device_signing_keys where device_id=d) then raise exception 'FALSE_TRUST'; end if;
 if not exists(select 1 from public.messaging_device_enrollment_requests where request_id=rid and status='pending') then raise exception 'REQUEST_CHANGED'; end if;
end $t$;
rollback;
