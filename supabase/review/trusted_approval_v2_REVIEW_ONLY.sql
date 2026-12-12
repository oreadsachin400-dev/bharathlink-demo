-- REVIEW ONLY: no API grants. Requires independent audit and actual signature verification.
-- The verifier, not a caller, must validate ECDSA over the exact context before commit.
create schema bl_approval_review_v2;
revoke all on schema bl_approval_review_v2 from public,anon,authenticated,service_role;
create function bl_approval_review_v2.context(u uuid,s uuid,rid uuid,cid uuid,approver uuid,approver_session uuid)
returns jsonb language plpgsql security invoker set search_path='' as $f$
declare r public.messaging_device_enrollment_requests%rowtype; p bl_dual_proof_v2.challenges%rowtype; k public.messaging_device_signing_keys%rowtype; payload text;
begin
 if u is null or s is null or rid is null or cid is null or approver is null or approver_session is null or s=approver_session then return null; end if;
 r:=bl_dual_proof_v2.live_request(u,s,rid);
 if r.request_id is null or r.proposed_device_id=approver then return null; end if;
 perform 1 from auth.sessions a where a.id=approver_session and a.user_id=u and (a.not_after is null or a.not_after>clock_timestamp()) for share;
 if not found then return null; end if;
 select * into p from bl_dual_proof_v2.challenges where id=cid and user_id=u and session_id=s and request_id=rid and device_id=r.proposed_device_id
 and state='PROVEN' and finished_at is not null and expires_at>clock_timestamp()
 and transcript::jsonb->'ecdhPublic'=r.proposed_public_key_jwk and transcript::jsonb->'signingPublic'=r.proposed_signing_public_key_jwk for update;
 if not found then return null; end if;
 perform 1 from public.messaging_devices where id=approver and user_id=u and revoked_at is null for share;
 if not found then return null; end if;
 select * into k from public.messaging_device_signing_keys where device_id=approver and user_id=u and revoked_at is null and verified_at is not null and verified_at<=r.created_at and verification_method in ('trusted_device_signature','audited_recovery') for share;
 if not found then return null; end if;
 if k.signing_public_key_jwk->>'x'=r.proposed_signing_public_key_jwk->>'x' and k.signing_public_key_jwk->>'y'=r.proposed_signing_public_key_jwk->>'y' then return null; end if;
 if exists(select 1 from public.messaging_devices d where d.user_id=u and d.public_key_jwk->>'x'=r.proposed_public_key_jwk->>'x' and d.public_key_jwk->>'y'=r.proposed_public_key_jwk->>'y') then return null; end if;
 if exists(select 1 from public.messaging_device_signing_keys sk where sk.user_id=u and sk.signing_public_key_jwk->>'x'=r.proposed_signing_public_key_jwk->>'x' and sk.signing_public_key_jwk->>'y'=r.proposed_signing_public_key_jwk->>'y') then return null; end if;
 payload:=concat_ws(E'\n','BHARATHLINK_TRUSTED_APPROVAL_REVIEW_V2',u::text,s::text,rid::text,cid::text,r.proposed_device_id::text,approver::text,approver_session::text,r.challenge_id::text,
 encode(extensions.digest(convert_to(p.transcript,'UTF8'),'sha256'),'hex'),
 encode(extensions.digest(convert_to(r.proposed_public_key_jwk::text,'UTF8'),'sha256'),'hex'),
 encode(extensions.digest(convert_to(r.proposed_signing_public_key_jwk::text,'UTF8'),'sha256'),'hex'),
 encode(extensions.digest(convert_to(k.signing_public_key_jwk::text,'UTF8'),'sha256'),'hex'),
 to_char(p.expires_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
 return jsonb_build_object('payload',payload,'signingPublicJwk',k.signing_public_key_jwk,'proofId',cid,'deviceId',r.proposed_device_id,'trustGranted',false);
end $f$;
create function bl_approval_review_v2.commit_after_signature(u uuid,s uuid,rid uuid,cid uuid,approver uuid,approver_session uuid,payload_hash text)
returns jsonb language plpgsql security invoker set search_path='' as $f$
declare ctx jsonb; r public.messaging_device_enrollment_requests%rowtype;
begin
 -- Review-only privileged simulation. This is not an independent ECDSA verifier.
 perform pg_advisory_xact_lock(hashtextextended('bl-approval-v2:'||u::text,0));
 ctx:=bl_approval_review_v2.context(u,s,rid,cid,approver,approver_session);
 if ctx is null or payload_hash is distinct from encode(extensions.digest(convert_to(ctx->>'payload','UTF8'),'sha256'),'hex') then raise exception 'APPROVAL_DENIED' using errcode='42501'; end if;
 select * into strict r from public.messaging_device_enrollment_requests where request_id=rid and user_id=u and status='pending' for update;
 insert into public.messaging_devices(id,user_id,public_key_jwk,key_algorithm,device_label) values(r.proposed_device_id,u,r.proposed_public_key_jwk,'ECDH-P256',r.device_label);
 insert into public.messaging_device_signing_keys(device_id,user_id,signing_public_key_jwk,verified_at,verification_method) values(r.proposed_device_id,u,r.proposed_signing_public_key_jwk,clock_timestamp(),'trusted_device_signature');
 update public.messaging_device_enrollment_requests set status='approved',approved_by_device_id=approver,consumed_at=clock_timestamp() where request_id=rid and user_id=u and status='pending';
 if not found then raise exception 'APPROVAL_DENIED' using errcode='42501'; end if;
 return jsonb_build_object('approved',true,'deviceId',r.proposed_device_id,'requestId',rid,'proofId',cid);
end $f$;
revoke all on all functions in schema bl_approval_review_v2 from public,anon,authenticated,service_role;
