begin;
-- REVIEW ONLY: privileged synthetic fixtures. Never grant trust to actual accounts.
do $t$
declare u uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); rid uuid; s uuid:=gen_random_uuid(); ctx jsonb; res jsonb;
 j jsonb:='{"kty":"EC","crv":"P-256","x":"Ijk1bniaB8jJMEgSG6N0CrNd6VzOu2BUk_Y-0Cz2H7o","y":"06IcUo0QpWzoOxIU8OBdDf0KDrnhmPDlilJ2opy_PFg"}';
 k jsonb:='{"kty":"EC","crv":"P-256","x":"UQNtqX6PRmwzyUGVlVKps9awy7xC1CB0cccIhJYaNVM","y":"O1-QhnNIwoJ9Qgv3YWGZG6S9xCDScWUylyBSTYqtiGI"}';
begin
 insert into auth.users(id) values(u);
 insert into auth.sessions(id,user_id) values(s,u);
 insert into public.messaging_devices(id,user_id,public_key_jwk,key_algorithm) values(a,u,j,'ECDH-P256');
 insert into public.messaging_device_signing_keys(device_id,user_id,signing_public_key_jwk,verified_at,verification_method) values(a,u,k,clock_timestamp()-interval '1 minute','audited_recovery');
 execute 'set local role authenticated';
 perform set_config('request.jwt.claim.sub',u::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',u,'role','authenticated','session_id',s)::text,true);
 rid:=public.request_messaging_device_enrollment(d,j,'synthetic review',k);
 if public.is_my_messaging_device_active(d) then raise exception 'unexpected activation'; end if;
 if has_function_privilege('authenticated','public.bl20_commit_device_approval(uuid,uuid,uuid,text,text)','EXECUTE') then raise exception 'unsafe ACL'; end if;
 execute 'reset role';
 if exists(select 1 from bl20_candidate_v1_private.proofs where user_id=u and device_id=d) then raise exception 'unexpected proof'; end if;
 ctx:=public.bl20_device_approval_context(u,rid,a);
 if ctx is null then raise exception 'context changed; re-review'; end if;
 -- Model only the privileged post-signature DB call, not an actual cryptographic proof.
 res:=public.bl20_commit_device_approval(u,rid,a,encode(extensions.digest(convert_to(ctx->>'payload','UTF8'),'sha256'),'hex'),ctx->>'signingKeyDigest');
 if res->>'approved' is distinct from 'true' then raise exception 'commit contract changed'; end if;
 if not exists(select 1 from public.messaging_device_signing_keys where user_id=u and device_id=d) then raise exception 'unexpected missing signer'; end if;
end $t$;
rollback;
select 'CONFIRMED_GAP: privileged approval accepts candidate without possession record; all synthetic fixtures rolled back' as result;