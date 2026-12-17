-- BharathLink-20-TEST only. Adapted from f23dc58f401f547eda799491b5b7b0f6d60e615a tests/kyc195/integration.sql and tests/kyc212 session, claims, integrate and roles.
-- No public RPC, login roles, grants, mock sessions, keys or evidence seeds.
-- Private staging only. Independent verifier and authenticated gateway required before activation.
create schema auth212;
-- Server-only. Synthetic UUIDs. No OTP, phone, SIM, email or device input.
create schema gate195;
create table gate195.sessions(
 sid uuid primary key, account_id uuid not null, bearer_hash bytea unique not null,
 expires timestamptz not null, active boolean not null default true,
 unique(sid,account_id));
create table gate195.bindings(
 challenge uuid primary key references kyc_ledger_test.challenges,
 sid uuid not null, account_id uuid not null,
 foreign key(sid,account_id) references gate195.sessions(sid,account_id));
create table gate195.verified(
 challenge uuid primary key references gate195.bindings,
 evidence uuid not null unique, outcome text not null
 check(outcome in ('NO_MATCH','EXACT_MATCH','POSSIBLE_MATCH','UNKNOWN','UNAVAILABLE')),
 subject uuid, valid_until timestamptz not null,
 check((outcome='NO_MATCH')=(subject is not null)));
create table gate195.routes(
 challenge uuid primary key references gate195.verified,
 outcome text not null, action text not null,
 created_at timestamptz not null default clock_timestamp());

create function gate195.auth(token text) returns gate195.sessions
language plpgsql set search_path='' as $$
declare s gate195.sessions;
begin
 if current_setting('transaction_isolation')<>'read committed' then raise exception 'isolation'; end if;
 select * into s from gate195.sessions where bearer_hash=sha256(convert_to(token,'UTF8'))
 and active for update;
 if not found or s.expires<=clock_timestamp() then raise exception 'session denied'; end if;
 return s;
end$$;

create function gate195.start(token text) returns uuid
language plpgsql security invoker set search_path='' as $$
declare s gate195.sessions; nonce uuid:=gen_random_uuid();
begin
 s:=gate195.auth(token);
 insert into kyc_ledger_test.challenges(id,account_id,expires_at)
 values(nonce,s.account_id,least(s.expires,clock_timestamp()+interval '90 seconds'));
 insert into gate195.bindings values(nonce,s.sid,s.account_id);
 return nonce;
end$$;

-- Only the off-client signature verifier owns the attestation capability.
create function gate195.attest(acc uuid,session_id uuid,nonce uuid,proof uuid,
 decision text,person uuid,deadline timestamptz) returns void
language plpgsql security invoker set search_path='' as $$
begin
 if deadline is null or not isfinite(deadline) or deadline<=clock_timestamp()
    or deadline>clock_timestamp()+interval '90 seconds' or not exists(
   select from gate195.bindings b join kyc_ledger_test.challenges c on c.id=b.challenge
   join gate195.sessions s on s.sid=b.sid and s.account_id=b.account_id
   where b.challenge=nonce and b.account_id=acc and b.sid=session_id and c.account_id=acc
   and c.consumed_at is null and s.active and least(c.expires_at,s.expires)>clock_timestamp())
 then raise exception 'attestation denied'; end if;
 insert into gate195.verified values(nonce,proof,decision,person,deadline);
end$$;


create function auth212.lock_live(p_sid uuid,p_account uuid,p_exp timestamptz) returns boolean
language plpgsql security invoker set search_path='' as $$
declare deadline timestamptz;
begin
 if current_setting('transaction_isolation') <> 'read committed' or p_exp is null or not isfinite(p_exp) then return false; end if;
 if p_exp<=clock_timestamp() or p_account is distinct from auth.uid()
    or p_sid::text is distinct from auth.jwt()->>'session_id' then return false; end if;
 select coalesce(s.not_after,p_exp) into deadline
 from auth.sessions s join auth.users u on u.id=s.user_id
 where s.id=p_sid and s.user_id=p_account and s.oauth_client_id is null
 and u.is_anonymous is false and u.deleted_at is null and u.email_confirmed_at is not null
 and (u.banned_until is null or u.banned_until<=clock_timestamp()) for share of s,u;
 if not found then return false; end if;
 perform 1 from auth.refresh_tokens t where t.session_id=p_sid and t.revoked is false for share;
 if not found then return false; end if;
 return least(deadline,p_exp)>clock_timestamp();
end $$;
revoke all on schema auth212 from public,anon,authenticated,service_role;
revoke all on all tables in schema auth212 from public,anon,authenticated,service_role;
revoke all on all functions in schema auth212 from public,anon,authenticated,service_role;

-- TEST ONLY. Claims must originate from a signature-verifying trusted gateway.
-- This function does not verify JWT signatures and must not be exposed as an RPC.
create function auth212.claims_live(j jsonb) returns boolean
language plpgsql security invoker set search_path='' as $$
declare expiry timestamptz; sid uuid; uid uuid;
begin
 if jsonb_typeof(j) is distinct from 'object'
 or j->>'iss' is distinct from 'https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1'
 or j->'aud' is distinct from '"authenticated"'::jsonb
 or j->>'role' is distinct from 'authenticated'
 or j->'is_anonymous' is distinct from 'false'::jsonb
 or jsonb_typeof(j->'exp') is distinct from 'number'
 or jsonb_typeof(j->'sub') is distinct from 'string'
 or jsonb_typeof(j->'session_id') is distinct from 'string'
 then return false; end if;
 if (j->>'exp') !~ '^[0-9]{1,12}$' then return false; end if;
 expiry:=to_timestamp((j->>'exp')::double precision);
 sid:=(j->>'session_id')::uuid;
 uid:=(j->>'sub')::uuid;
 return auth212.lock_live(sid,uid,expiry);
exception when invalid_text_representation or datetime_field_overflow or numeric_value_out_of_range then return false;
end $$;
revoke all on function auth212.claims_live(jsonb) from public,anon,authenticated,service_role;

-- Existing gateway bearer remains required.
create function gate195.finish212(token text,nonce uuid,p_claim_exp timestamptz) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare s gate195.sessions; v gate195.verified; c kyc_ledger_test.challenges;
 result jsonb; action text; decision text;
begin
 s:=gate195.auth(token);
 if not auth212.lock_live(s.sid,s.account_id,p_claim_exp) then raise exception 'authority denied'; end if;
 -- Same account, including different live sessions. Subject uniqueness is enforced
 -- independently by the existing core INSERT ON CONFLICT and its unique index.
 perform pg_advisory_xact_lock(hashtextextended(s.account_id::text,195));
 select ch.* into c from kyc_ledger_test.challenges ch join gate195.bindings b on b.challenge=ch.id
 where ch.id=nonce and b.sid=s.sid and b.account_id=s.account_id and ch.account_id=s.account_id
 and ch.consumed_at is null for update of ch;
 if not found then raise exception 'challenge denied'; end if;
 select * into v from gate195.verified where challenge=nonce;
 if not found then raise exception 'missing verification'; end if;
 if least(c.expires_at,v.valid_until,s.expires)<=clock_timestamp() then raise exception 'expired'; end if;
 decision:=v.outcome;
 if decision='NO_MATCH' and exists(select from blid_core_v1_test.account_links where account_id=s.account_id) then
   -- No second issuance for a linked account. Do not confirm a different person's identity.
   if exists(select from blid_core_v1_test.account_links l join blid_core_v1_test.identities i using(blid)
       where l.account_id=s.account_id and i.synthetic_subject=v.subject)
   then decision:='EXACT_MATCH'; else decision:='POSSIBLE_MATCH'; end if;
 end if;
 if decision='NO_MATCH' then
   result:=kyc_ledger_test.consume_synthetic(s.account_id,nonce,v.evidence,v.subject);
   if result->>'action'='ISSUED_TEST_BLID' then
     insert into blid_core_v1_test.account_links(account_id,blid) values(s.account_id,(result->>'blid')::uuid);
   elsif result->>'action' is distinct from 'SECURE_RECOVERY_REQUIRED' then
     raise exception 'issuance denied';
   end if;
 else
   action:=kyc_ledger_test.consume_nonissuance(s.account_id,nonce,v.evidence,decision);
   if action is null or action='CHALLENGE_REJECTED' then raise exception 'decision denied'; end if;
   result:=jsonb_build_object('outcome',decision,'action',action);
 end if;
 -- A recovery route is only a pending instruction, never a grant or account transfer.
 insert into gate195.routes(challenge,outcome,action) values(nonce,result->>'outcome',result->>'action');
 if least(c.expires_at,v.valid_until,s.expires)<=clock_timestamp() then raise exception 'expired'; end if;
 if not auth212.lock_live(s.sid,s.account_id,p_claim_exp) then raise exception 'authority expired'; end if;
 return result;
end$$;

revoke all on function gate195.finish212(text,uuid,timestamptz) from public,anon,authenticated,service_role;
-- No client grant: fixture owner invokes with trusted verified claim expiry.

create function gate195.verified_finish212(p_claims jsonb,p_bearer text,p_challenge uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare s gate195.sessions;
begin
 if p_claims is null or p_claims is distinct from auth.jwt() then raise exception 'session mismatch'; end if;
 s:=gate195.auth(p_bearer);
 if s.sid::text is distinct from p_claims->>'session_id'
 or s.account_id::text is distinct from p_claims->>'sub'
 or not auth212.claims_live(p_claims) then
 raise exception 'authority denied';
 end if;
 return gate195.finish212(p_bearer,p_challenge,to_timestamp((p_claims->>'exp')::double precision));
end $$;
revoke all on function gate195.verified_finish212(jsonb,text,uuid) from public,anon,authenticated,service_role;

alter table gate195.sessions enable row level security;
alter table gate195.bindings enable row level security;
alter table gate195.verified enable row level security;
alter table gate195.routes enable row level security;
revoke all on schema gate195,auth212 from public,anon,authenticated,service_role,authenticator;
revoke all on all tables in schema gate195,auth212 from public,anon,authenticated,service_role,authenticator;
revoke all on all functions in schema gate195,auth212 from public,anon,authenticated,service_role,authenticator;
do $checks$
declare report record;
begin
 select * into report from (with ns as (select oid from pg_namespace where nspname in ('gate195','auth212')),
 r as (select unnest(array['anon','authenticated','service_role','authenticator']) role_name)
select (select count(*) from pg_proc where pronamespace in (select oid from ns)) functions,
(select count(*) from pg_proc where pronamespace in (select oid from ns) and prosecdef) elevated,
(select count(*) from ns,r where has_schema_privilege(r.role_name,ns.oid,'USAGE')) schema_access,
(select count(*) from pg_proc p,r where p.pronamespace in (select oid from ns) and has_function_privilege(r.role_name,p.oid,'EXECUTE')) execute_access,
(select count(*) from pg_class t,r where t.relkind='r' and t.relnamespace in (select oid from ns) and (not t.relrowsecurity or has_table_privilege(r.role_name,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))) table_access,
(select count(*) from blid_core_v1_test.account_links) links,
(select count(*) from blid_core_v1_test.identities) identities,
(select count(*) from kyc_ledger_test.evidence) evidence,
(select count(*) from gate195.sessions) sessions) checks;
 if report.functions<>7 or report.elevated+report.schema_access+report.execute_access+report.table_access<>0 then raise exception 'permissions'; end if;
 if auth212.claims_live('{}'::jsonb) is distinct from false or auth212.lock_live(gen_random_uuid(),gen_random_uuid(),clock_timestamp()-interval '1 second') is distinct from false then raise exception 'invalid claims accepted'; end if;
 begin
  perform gate195.verified_finish212(null,'invalid',gen_random_uuid());
  raise exception 'absent authority accepted';
 exception when raise_exception then if sqlerrm<>'session mismatch' then raise; end if; end;
 begin
  perform gate195.start('invalid');
  raise exception 'unknown bearer accepted';
 exception when raise_exception then if sqlerrm<>'session denied' then raise; end if; end;
 begin
  perform gate195.attest(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'UNKNOWN',null,clock_timestamp()+interval '30 seconds');
  raise exception 'unbound evidence accepted';
 exception when raise_exception then if sqlerrm<>'attestation denied' then raise; end if; end;
end $checks$;