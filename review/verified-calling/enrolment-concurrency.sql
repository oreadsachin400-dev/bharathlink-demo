create role anon; create role authenticated; create role service_role; create role blid_call_runtime;
create schema blid_call_test; create schema blid_core_v1_test;
-- Synthetic session predicate only; hosted auth is not tested here.
create function blid_core_v1_test.device_session_live(uuid,uuid) returns boolean language sql as $$select true$$;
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
commit;
insert into blid_call_test.enrolment_challenge_candidate values(repeat('A',43),'00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000003',repeat('B',43),now(),now()+interval '60 seconds',null);
insert into blid_call_test.enrolment_operator_candidate values(repeat('A',43),now()+interval '60 seconds',null);
