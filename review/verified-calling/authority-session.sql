-- REVIEW ONLY: reuse existing TEST session guard; no public RPC.
-- Trusted adapter must verify JWT signature, issuer, audience, expiry and
-- derive actor/session from claims, never request body.
create function bl_org_call_authority_review.issue_bound(p_session uuid,p_id uuid,p_org uuid,p_endpoint uuid,p_target uuid,p_actor uuid,p_expires timestamptz)
returns boolean language plpgsql security invoker set search_path='' as $$
begin
 if p_actor is null or p_session is null or blid_core_v1_test.device_session_live(p_actor,p_session) is not true then return false; end if;
 return bl_org_call_authority_review.issue(p_id,p_org,p_endpoint,p_target,p_actor,p_expires);
end $$;
create function bl_org_call_authority_review.revoke_bound(p_session uuid,p_id uuid,p_actor uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
begin
 if p_actor is null or p_session is null or blid_core_v1_test.device_session_live(p_actor,p_session) is not true then return false; end if;
 return bl_org_call_authority_review.revoke(p_id,p_actor);
end $$;
revoke all on function bl_org_call_authority_review.issue_bound(uuid,uuid,uuid,uuid,uuid,uuid,timestamptz),bl_org_call_authority_review.revoke_bound(uuid,uuid,uuid) from public,anon,authenticated,service_role;
-- Existing guard requires confirmed email and live refresh token.
-- Owner provenance, user-ban concurrency and trusted adapter remain pending.
