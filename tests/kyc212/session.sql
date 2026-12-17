-- Disposable fixture only; no hosted migration or real auth data.
create schema auth212;
create table auth212.sessions(sid uuid primary key, account_id uuid not null, expires timestamptz not null, active boolean not null);
create table auth212.refresh_tokens(id uuid primary key, sid uuid not null references auth212.sessions, revoked boolean not null);
-- Caller must be a trusted verifier of signed claims, not an untrusted client.
create function auth212.lock_live(p_sid uuid,p_account uuid,p_exp timestamptz) returns boolean
language plpgsql security invoker set search_path='' as $$
declare deadline timestamptz;
begin
 if current_setting('transaction_isolation') <> 'read committed' or p_exp is null or not isfinite(p_exp) then return false; end if;
 select expires into deadline from auth212.sessions where sid=p_sid and account_id=p_account and active for share;
 if not found then return false; end if;
 perform 1 from auth212.refresh_tokens where sid=p_sid and not revoked for share;
 if not found then return false; end if;
 return least(deadline,p_exp)>clock_timestamp();
end $$;
revoke all on schema auth212 from public,anon,authenticated,service_role;
revoke all on all tables in schema auth212 from public,anon,authenticated,service_role;
revoke all on all functions in schema auth212 from public,anon,authenticated,service_role;
