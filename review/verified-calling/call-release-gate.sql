-- REVIEW ONLY: private adapter release gate.
-- Current existing trust-status function reports SECURITY_HOLD.
-- No positive release path is implemented or authorized.
create function bl_org_call_authority_review.call_release_gate()
returns boolean language sql stable security invoker set search_path='' as $$
 select false
$$;
revoke all on function bl_org_call_authority_review.call_release_gate() from public,anon,authenticated,service_role;
-- Future adapter must derive release approval from independently approved
-- server governance, never from a client claim or signing-key presence.
