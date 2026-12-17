-- Disposable fixture only. Trusted verifier role is not a client role.
create role verifier212 nologin noinherit;
create function gate195.verified_finish212(p_claims jsonb,p_bearer text,p_challenge uuid)
returns jsonb language plpgsql security definer set search_path='' as $$
declare s gate195.sessions;
begin
 s:=gate195.auth(p_bearer);
 if s.sid::text is distinct from p_claims->>'session_id'
 or s.account_id::text is distinct from p_claims->>'sub'
 or not auth212.claims_live(p_claims) then
 raise exception 'authority denied';
 end if;
 return gate195.finish212(p_bearer,p_challenge,to_timestamp((p_claims->>'exp')::double precision));
end $$;
revoke all on function gate195.verified_finish212(jsonb,text,uuid) from public,anon,authenticated,service_role;
grant usage on schema gate195 to verifier212;
grant execute on function gate195.verified_finish212(jsonb,text,uuid) to verifier212;
-- Only a server-side signature verifier may assume verifier212.
-- No membership granted; no direct issuance or table grants.
