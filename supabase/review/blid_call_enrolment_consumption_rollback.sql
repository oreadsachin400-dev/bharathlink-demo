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
do $$ declare u uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); n text:=repeat('A',43); f text:=repeat('B',43); t timestamptz:=clock_timestamp(); begin
insert into auth.users(id,email_confirmed_at,is_anonymous) values(u,t,false);
insert into auth.sessions(id,user_id,not_after) values(s,u,t+interval '1 hour');
insert into auth.refresh_tokens(token,user_id,session_id,revoked) values(gen_random_uuid()::text,u::text,s,false);
insert into blid_call_test.enrolment_challenge_candidate values(n,u,s,d,f,t,t+interval '60 seconds',null);
if blid_call_test.consume_enrolment_candidate(n,gen_random_uuid(),s,d,f) then raise exception 'account'; end if;
if blid_call_test.consume_enrolment_candidate(n,u,gen_random_uuid(),d,f) then raise exception 'session'; end if;
if blid_call_test.consume_enrolment_candidate(n,u,s,gen_random_uuid(),f) then raise exception 'device'; end if;
if blid_call_test.consume_enrolment_candidate(n,u,s,d,repeat('C',43)) then raise exception 'fingerprint'; end if;
if not blid_call_test.consume_enrolment_candidate(n,u,s,d,f) then raise exception 'valid'; end if;
if blid_call_test.consume_enrolment_candidate(n,u,s,d,f) then raise exception 'replay'; end if;
update blid_call_test.enrolment_challenge_candidate set consumed_at=null,issued_at=t-interval '120 seconds',expires_at=t-interval '60 seconds';
if blid_call_test.consume_enrolment_candidate(n,u,s,d,f) then raise exception 'expired'; end if;
update blid_call_test.enrolment_challenge_candidate set issued_at=t,expires_at=t+interval '60 seconds';
update auth.refresh_tokens set revoked=true where session_id=s;
if blid_call_test.consume_enrolment_candidate(n,u,s,d,f) then raise exception 'revoked session'; end if;
end $$;
select 'PASS' as result,8 as checks;
rollback;