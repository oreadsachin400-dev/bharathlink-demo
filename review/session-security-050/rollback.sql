-- REVIEW ONLY. Restore captured previous definition only after authorized rollback.
CREATE OR REPLACE FUNCTION blid_app_gate_v1.session_valid() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO '' AS $$
select exists(select 1 from auth.sessions s join auth.users u on u.id=s.user_id
where s.id::text=auth.jwt()->>'session_id' and s.user_id=auth.uid()
and auth.jwt()->>'role'='authenticated'
and (s.not_after is null or s.not_after>now())
and not u.is_anonymous and u.deleted_at is null and (u.banned_until is null or u.banned_until<=now()));
$$;
