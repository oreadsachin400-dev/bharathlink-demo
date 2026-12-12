begin;
-- Synthetic database boundary tests only: no real signatures or trust grants.
do $t$
declare a uuid:=gen_random_uuid(); b uuid:=gen_random_uuid(); da uuid:=gen_random_uuid(); ch uuid:=gen_random_uuid(); expired_ch uuid:=gen_random_uuid();
 j jsonb:='{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}';
 k jsonb:='{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"sBy9HAHlgUZaYPsGfJqB7DhM7O_3ZFK6eQlH1OAgqIA"}';
 h1 text; h2 text; result jsonb;
begin
 insert into auth.users(id) values(a),(b);
 insert into public.messaging_devices(id,user_id,public_key_jwk,key_algorithm) values(da,a,j,'ECDH-P256');
 h1:=bl_e2ee_bootstrap.p256_fingerprint(j); h2:=bl_e2ee_bootstrap.p256_fingerprint(k);
 if h1 is null or h2 is null or h1=h2 then raise exception 'FINGERPRINT'; end if;
 if has_function_privilege('authenticated','public.bl20_continuity_finish(uuid,uuid)','EXECUTE') or has_function_privilege('anon','public.bl20_continuity_finish(uuid,uuid)','EXECUTE') then raise exception 'UNSAFE_GRANT'; end if;
 if public.bl20_continuity_original(b,da) is not null then raise exception 'CROSS_OWNER'; end if;
 if public.bl20_continuity_begin(a,da,ch,j,k,h1,h2,repeat('A',43),clock_timestamp()+interval '4 minutes') is distinct from true then raise exception 'BEGIN_FAIL'; end if;
 if public.bl20_continuity_finish(a,ch) is not null then raise exception 'UNCLAIMED_FINISH'; end if;
 if public.bl20_continuity_claim(b,ch) is not null then raise exception 'CROSS_OWNER_CLAIM'; end if;
 if public.bl20_continuity_claim(a,ch) is null then raise exception 'CLAIM_FAIL'; end if;
 if public.bl20_continuity_claim(a,ch) is not null then raise exception 'CLAIM_REPLAY'; end if;
 result:=public.bl20_continuity_finish(a,ch);
 if result->>'status' is distinct from 'continuity_proven_not_trusted' or result->>'trustGranted' is distinct from 'false' then raise exception 'FALSE_TRUST'; end if;
 if public.bl20_continuity_finish(a,ch) is not null then raise exception 'FINISH_REPLAY'; end if;
 if exists(select 1 from public.messaging_device_signing_keys where user_id=a) then raise exception 'SIGNER_CREATED'; end if;
 execute 'set local role authenticated';
 perform set_config('request.jwt.claim.sub',a::text,true);
 perform set_config('request.jwt.claims',jsonb_build_object('sub',a,'role','authenticated')::text,true);
 result:=public.bl20_my_e2ee_trust_status();
 if result->>'releaseState' is distinct from 'SECURITY_HOLD' or result->>'verifiedSigningDeviceCount' is distinct from '0' or result->>'deviceApprovalEnabled' is distinct from 'false' then raise exception 'STATUS_FALSE'; end if;
 execute 'reset role';
end $t$;
rollback;
select 'PASS_CONTINUITY_BOUNDARY_NO_TRUST' as result;