-- REVIEW ONLY: atomic storage primitive, NOT a signature verifier.
-- No caller-facing grants. Must be invoked only inside trusted transaction
-- after signature verification and locked revalidation of all authority.
create function bl_org_call_authority_review.consume_challenge(p_nonce uuid,p_call uuid,p_session uuid,p_actor uuid,p_device uuid,p_authority uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare n integer; t timestamptz;
begin
 if bl_org_call_authority_review.call_release_gate() is not true then return false; end if;
 if bl_org_call_authority_review.lock_call_context(p_session,p_actor,p_call,p_authority,p_device) is not true then return false; end if;
 t:=clock_timestamp();
 update bl_org_call_authority_review.call_challenges
 set consumed_at=t
 where nonce=p_nonce and call_id=p_call and session_id=p_session and caller_id=p_actor and device_id=p_device and authority_id=p_authority and consumed_at is null and issued_at<=t and expires_at>t;
 get diagnostics n=row_count;
 return n=1;
end $$;
revoke all on function bl_org_call_authority_review.consume_challenge(uuid,uuid,uuid,uuid,uuid,uuid) from public,anon,authenticated,service_role;
-- Both gates currently deny. No acceptance record or badge is produced.
-- Future adapter must bind recipient and full signed transcript and record
-- acceptance atomically; this primitive alone must never authorize a call.
