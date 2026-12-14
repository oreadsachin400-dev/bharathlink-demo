-- REVIEW ONLY: locked relational context for a future private adapter.
-- Does not establish canonical device trust or authorize any call.
create function bl_org_call_authority_review.lock_call_context(p_session uuid,p_actor uuid,p_call uuid,p_grant uuid,p_device uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare g bl_org_call_authority_review.grants%rowtype; t timestamptz;
begin
 if not bl_org_call_authority_review.call_release_gate() then return false; end if;
 if blid_core_v1_test.device_session_live(p_actor,p_session) is not true then return false; end if;
 select * into g from bl_org_call_authority_review.grants where id=p_grant and user_id=p_actor;
 if not found then return false; end if;
 perform 1 from public.entity_profiles where id=g.organization_id and verification_status='verified' and verification_expires_at>clock_timestamp() for update;
 if not found then return false; end if;
 perform 1 from public.entity_endpoints where id=g.endpoint_id and entity_id=g.organization_id and endpoint_type='mobile' and verification_status='verified' and revoked_at is null and verification_expires_at>clock_timestamp() for update;
 if not found then return false; end if;
 perform 1 from public.entity_authorized_users where entity_id=g.organization_id and user_id=p_actor and member_status='active' for update;
 if not found then return false; end if;
 perform 1 from bl_org_call_authority_review.grants where id=p_grant and user_id=p_actor and revoked_at is null and expires_at>clock_timestamp() for update;
 if not found then return false; end if;
 perform 1 from public.bl20_call_invitations where id=p_call and caller_user_id=p_actor and recipient_user_id<>p_actor and group_call_id is null and ended_at is null and expires_at>clock_timestamp() for update;
 if not found then return false; end if;
 perform 1 from public.messaging_devices where id=p_device and user_id=p_actor and revoked_at is null for update;
 if not found then return false; end if;
 perform 1 from public.messaging_device_signing_keys where device_id=p_device and user_id=p_actor and revoked_at is null and verified_at is not null and verification_method in ('trusted_device_signature','audited_recovery') for update;
 if not found then return false; end if;
 -- Deliberately deny until canonical trust, invitation status, session/device
 -- binding, owner provenance and shared revocation lock protocol are approved.
 return false;
end $$;
revoke all on function bl_org_call_authority_review.lock_call_context(uuid,uuid,uuid,uuid,uuid) from public,anon,authenticated,service_role;
