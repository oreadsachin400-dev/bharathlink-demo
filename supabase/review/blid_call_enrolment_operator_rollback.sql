begin;
create table blid_call_test.enrolment_challenge_candidate(
nonce text primary key check(nonce ~ '^[A-Za-z0-9_-]{43}$'),
account_id uuid not null, session_id uuid not null, device_id uuid not null,
fingerprint text not null check(fingerprint ~ '^[A-Za-z0-9_-]{43}$'),
issued_at timestamptz not null, expires_at timestamptz not null,
consumed_at timestamptz, check(expires_at=issued_at+interval '60 seconds'));
alter table blid_call_test.enrolment_challenge_candidate enable row level security;
revoke all on blid_call_test.enrolment_challenge_candidate from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.consume_enrolment_candidate(n text,u uuid,s uuid,d uuid,f text) returns boolean language plpgsql set search_path='' as $$
begin
if not blid_core_v1_test.device_session_live(u,s) then return false; end if;
update blid_call_test.enrolment_challenge_candidate c set consumed_at=clock_timestamp()
where c.nonce=n and c.account_id=u and c.session_id=s and c.device_id=d and c.fingerprint=f and c.consumed_at is null and c.issued_at<=clock_timestamp() and c.expires_at>clock_timestamp();
return found;
end $$;
revoke all on function blid_call_test.consume_enrolment_candidate(text,uuid,uuid,uuid,text) from public,anon,authenticated,service_role,blid_call_runtime;
create table blid_call_test.enrolment_operator_candidate(nonce text primary key references blid_call_test.enrolment_challenge_candidate(nonce),expires_at timestamptz not null,consumed_at timestamptz);
alter table blid_call_test.enrolment_operator_candidate enable row level security;
revoke all on blid_call_test.enrolment_operator_candidate from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.consume_approved_candidate(n text,u uuid,s uuid,d uuid,f text) returns boolean language plpgsql set search_path='' as $$
begin
 perform 1 from blid_call_test.enrolment_operator_candidate a where a.nonce=n and a.consumed_at is null and a.expires_at>clock_timestamp() for update;
 if not found then return false; end if;
 if not blid_call_test.consume_enrolment_candidate(n,u,s,d,f) then return false; end if;
 update blid_call_test.enrolment_operator_candidate set consumed_at=clock_timestamp() where nonce=n;
 return true;
end $$;
revoke all on function blid_call_test.consume_approved_candidate(text,uuid,uuid,uuid,text) from public,anon,authenticated,service_role,blid_call_runtime;
do $$ declare u uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); n text:=repeat('A',43); f text:=repeat('B',43); t timestamptz:=clock_timestamp(); begin
insert into auth.users(id,email_confirmed_at,is_anonymous) values(u,t,false);
insert into auth.sessions(id,user_id,not_after) values(s,u,t+interval '1 hour');
insert into auth.refresh_tokens(token,user_id,session_id,revoked) values(gen_random_uuid()::text,u::text,s,false);
insert into blid_call_test.enrolment_challenge_candidate values(n,u,s,d,f,t,t+interval '60 seconds',null);
if blid_call_test.consume_approved_candidate(n,u,s,d,f) then raise exception 'missing approval'; end if;
insert into blid_call_test.enrolment_operator_candidate values(n,t-interval '1 second',null);
if blid_call_test.consume_approved_candidate(n,u,s,d,f) then raise exception 'expired approval'; end if;
update blid_call_test.enrolment_operator_candidate set expires_at=t+interval '60 seconds';
if blid_call_test.consume_approved_candidate(n,u,s,d,repeat('C',43)) then raise exception 'wrong key'; end if;
if exists(select from blid_call_test.enrolment_operator_candidate where consumed_at is not null) then raise exception 'partial consumption'; end if;
begin
if not blid_call_test.consume_approved_candidate(n,u,s,d,f) then raise exception 'valid approval'; end if;
raise division_by_zero;
exception when division_by_zero then null; end;
if exists(select from blid_call_test.enrolment_operator_candidate where consumed_at is not null) or exists(select from blid_call_test.enrolment_challenge_candidate where consumed_at is not null) then raise exception 'rollback'; end if;
if not blid_call_test.consume_approved_candidate(n,u,s,d,f) then raise exception 'valid'; end if;
if blid_call_test.consume_approved_candidate(n,u,s,d,f) then raise exception 'replay'; end if;
end $$;
select 'PASS' as result,7 as checks; rollback;