-- Run together with review DDL inside one transaction; never apply standalone.
-- begin; [review DDL]
do $t$
declare u uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); a_s uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); rid uuid; cid uuid:=gen_random_uuid(); p uuid:=gen_random_uuid(); raw text; ctx jsonb; result jsonb; h text; role_name text;
 j jsonb:='{"kty":"EC","crv":"P-256","x":"Ijk1bniaB8jJMEgSG6N0CrNd6VzOu2BUk_Y-0Cz2H7o","y":"06IcUo0QpWzoOxIU8OBdDf0KDrnhmPDlilJ2opy_PFg"}';
 k jsonb:='{"kty":"EC","crv":"P-256","x":"UQNtqX6PRmwzyUGVlVKps9awy7xC1CB0cccIhJYaNVM","y":"O1-QhnNIwoJ9Qgv3YWGZG6S9xCDScWUylyBSTYqtiGI"}';
begin
 insert into auth.users(id) values(u);
 insert into auth.sessions(id,user_id) values(s,u),(a_s,u);
 -- Distinct legacy keys are synthetic DB fixtures, not actual possession assertions.
 insert into public.messaging_devices(id,user_id,public_key_jwk,key_algorithm) values(a,u,k,'ECDH-P256');
 insert into public.messaging_device_signing_keys(device_id,user_id,signing_public_key_jwk,verified_at,verification_method) values(a,u,j,clock_timestamp()-interval '1 minute','audited_recovery');
 insert into public.messaging_device_enrollment_requests(user_id,proposed_device_id,proposed_public_key_jwk,proposed_signing_public_key_jwk,proposed_key_algorithm) values(u,d,j,k,'ECDH-P256') returning request_id into rid;
 for role_name in select unnest(array['anon','authenticated','service_role']) loop
 if has_schema_privilege(role_name,'bl_approval_review_v2','USAGE') or has_function_privilege(role_name,'bl_approval_review_v2.commit_after_signature(uuid,uuid,uuid,uuid,uuid,uuid,text)','EXECUTE') then raise exception 'ACL'; end if; end loop;
 if bl_approval_review_v2.context(u,s,rid,cid,a,a_s) is not null then raise exception 'MISSING_PROOF'; end if;
 raw:=jsonb_build_object('domain','BHARATHLINK_DUAL_POSSESSION_REVIEW_V2','userId',u,'sessionId',s,'requestId',rid,'deviceId',d,'id',cid,'expires',floor(extract(epoch from clock_timestamp()+interval '90 seconds')*1000),'ecdhPublic',j,'signingPublic',k,'serverPublic',j,'salt',repeat('A',43))::text;
 h:=encode(extensions.digest(convert_to(raw,'UTF8'),'sha256'),'hex');
 perform bl_dual_proof_v2.issue(u,s,rid,raw,repeat('a',64));
 if bl_approval_review_v2.context(u,s,rid,cid,a,a_s) is not null then raise exception 'PENDING_PROOF'; end if;
 perform bl_dual_proof_v2.claim(u,s,rid,cid);
 result:=bl_dual_proof_v2.finish(u,s,rid,cid,repeat('a',64),h,true);
 if result->>'dualPossessionProven' is distinct from 'true' then raise exception 'FIXTURE_PROOF'; end if;
 if bl_approval_review_v2.context(u,s,rid,cid,a,s) is not null then raise exception 'SAME_SESSION'; end if;
 if bl_approval_review_v2.context(u,s,rid,gen_random_uuid(),a,a_s) is not null then raise exception 'WRONG_PROOF'; end if;
 if bl_approval_review_v2.context(u,s,rid,cid,d,a_s) is not null then raise exception 'SELF_APPROVAL'; end if;
 ctx:=bl_approval_review_v2.context(u,s,rid,cid,a,a_s);
 if ctx is null then raise exception 'CONTEXT'; end if;
 begin perform bl_approval_review_v2.commit_after_signature(u,s,rid,cid,a,a_s,repeat('b',64)); raise exception 'UNEXPECTED'; exception when insufficient_privilege then if sqlerrm<>'APPROVAL_DENIED' then raise; end if; end;
 update public.messaging_device_signing_keys set revoked_at=clock_timestamp() where device_id=a;
 if bl_approval_review_v2.context(u,s,rid,cid,a,a_s) is not null then raise exception 'REVOKED_SIGNER'; end if;
 update public.messaging_device_signing_keys set revoked_at=null where device_id=a;
 -- Privileged simulated signature verification only, never an actual authorization.
 result:=bl_approval_review_v2.commit_after_signature(u,s,rid,cid,a,a_s,encode(extensions.digest(convert_to(ctx->>'payload','UTF8'),'sha256'),'hex'));
 if result->>'approved' is distinct from 'true' then raise exception 'COMMIT'; end if;
 if not exists(select 1 from public.messaging_devices where id=d and user_id=u) then raise exception 'DEVICE_MISSING'; end if;
 if bl_approval_review_v2.context(u,s,rid,cid,a,a_s) is not null then raise exception 'REPLAY'; end if;
end $t$;
rollback;
