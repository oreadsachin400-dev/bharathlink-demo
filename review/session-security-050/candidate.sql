-- REVIEW ONLY. TEST project fsdusofbpwdrdvgexxyw. Not applied.
CREATE OR REPLACE FUNCTION blid_app_gate_v1.session_valid() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO '' AS $$
select coalesce(
auth.jwt()->>'iss'='https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1'
and auth.jwt()->>'aud'='authenticated'
and auth.jwt()->'is_anonymous'='false'::jsonb
and case when jsonb_typeof(auth.jwt()->'exp')='number' then (auth.jwt()->>'exp')::numeric>extract(epoch from statement_timestamp()) else false end
and exists(select 1 from auth.sessions s join auth.users u on u.id=s.user_id
where s.id::text=auth.jwt()->>'session_id' and s.user_id=auth.uid()
and auth.jwt()->>'role'='authenticated'
and s.oauth_client_id is null
and (s.not_after is null or s.not_after>now())
and not u.is_anonymous and u.deleted_at is null and (u.banned_until is null or u.banned_until<=now())
and exists(select 1 from auth.refresh_tokens t where t.session_id=s.id and t.revoked is false)),false);
$$;
