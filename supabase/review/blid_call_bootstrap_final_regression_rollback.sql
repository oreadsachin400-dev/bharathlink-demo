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
if not blid_call_test.bootstrap_session_candidate(u,s) then return false; end if;
update blid_call_test.enrolment_challenge_candidate c set consumed_at=clock_timestamp()
where c.nonce=n and c.account_id=u and c.session_id=s and c.device_id=d and c.fingerprint=f and c.consumed_at is null and c.issued_at<=clock_timestamp() and c.expires_at>clock_timestamp();
return found;
end $$;
revoke all on function blid_call_test.consume_enrolment_candidate(text,uuid,uuid,uuid,text) from public,anon,authenticated,service_role,blid_call_runtime;
create table blid_call_test.enrolment_operator_candidate(nonce text primary key references blid_call_test.enrolment_challenge_candidate(nonce),expires_at timestamptz not null,consumed_at timestamptz, approval_id uuid not null unique references blid_core_v1_test.device_approvals(id));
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
create table blid_call_test.p256_key_candidate(device uuid primary key, account_id uuid not null references blid_core_v1_test.account_links(account_id), blid uuid not null references blid_core_v1_test.identities(blid), x text not null check(x ~ '^[A-Za-z0-9_-]{43}$'), y text not null check(y ~ '^[A-Za-z0-9_-]{43}$'), fingerprint text not null unique check(fingerprint ~ '^[A-Za-z0-9_-]{43}$'), revoked_at timestamptz, unique(x,y));
alter table blid_call_test.p256_key_candidate enable row level security;
revoke all on blid_call_test.p256_key_candidate from public,anon,authenticated,service_role,blid_call_runtime;
create function blid_call_test.p256_key_guard_candidate() returns trigger language plpgsql set search_path='' as $$
begin
if tg_op='DELETE' then raise exception 'terminal registry' using errcode='23514'; end if;
if tg_op='UPDATE' then
if (new.device,new.account_id,new.blid,new.x,new.y,new.fingerprint) is distinct from (old.device,old.account_id,old.blid,old.x,old.y,old.fingerprint) or old.revoked_at is not null then raise exception 'immutable registry' using errcode='23514'; end if;
return new;
end if;
if not exists(select from blid_core_v1_test.account_links l join blid_core_v1_test.identity_devices d on d.blid=l.blid where l.account_id=new.account_id and l.blid=new.blid and d.device_token=new.device and d.revoked_at is null) then raise exception 'ownership mismatch' using errcode='23514'; end if;
return new;
end $$;
create trigger key_guard before insert or update or delete on blid_call_test.p256_key_candidate for each row execute function blid_call_test.p256_key_guard_candidate();
revoke all on function blid_call_test.p256_key_guard_candidate() from public,anon,authenticated,service_role,blid_call_runtime;
-- Private candidate: only a trusted signature verifier may eventually invoke this.
-- No grants, no Calling access, no HMAC provisioning.
create function blid_call_test.finish_bootstrap_candidate(n text,u uuid,s uuid,d uuid,b uuid,f text,x text,y text,a uuid) returns boolean language plpgsql set search_path='' as $$
begin
perform pg_advisory_xact_lock(137921,12026);
if x is null or y is null or f is null or x !~ '^[A-Za-z0-9_-]{43}$' or y !~ '^[A-Za-z0-9_-]{43}$' then return false; end if;
if f <> translate(rtrim(encode(sha256(convert_to('{"crv":"P-256","kty":"EC","x":"'||x||'","y":"'||y||'"}','UTF8')),'base64'),'='),'+/','-_') then return false; end if;
if not exists(select from blid_core_v1_test.account_links l where l.account_id=u and l.blid=b) then return false; end if;
if not exists(select from blid_core_v1_test.device_approvals p where p.id=a and p.blid=b and p.device_token=d and p.operation='BOOTSTRAP' and p.consumed_at is null) then return false; end if;
begin
if not exists(select from blid_call_test.enrolment_operator_candidate o where o.nonce=n and o.approval_id=a for update) then return false; end if;
if not blid_call_test.consume_approved_candidate(n,u,s,d,f) then return false; end if;
if blid_core_v1_test.apply_device_approval(a) <> 'DEVICE_REGISTERED' then raise exception 'bootstrap denied' using errcode='23514'; end if;
insert into blid_call_test.p256_key_candidate(device,account_id,blid,fingerprint,x,y) values(d,u,b,f,x,y);
exception when check_violation or unique_violation or foreign_key_violation then return false;
end;
return true;
end $$;
revoke all on function blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid) from public,anon,authenticated,service_role,blid_call_runtime;
create role blid_bootstrap_verifier_candidate nologin noinherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
grant usage on schema blid_call_test to blid_bootstrap_verifier_candidate;
grant execute on function blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid) to blid_bootstrap_verifier_candidate;
alter function blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid) security definer;
grant blid_bootstrap_verifier_candidate to postgres with set true, inherit false;
create role blid_bootstrap_owner_candidate nologin noinherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
grant blid_bootstrap_owner_candidate to postgres with set true, inherit false;
grant usage on schema blid_call_test,blid_core_v1_test to blid_bootstrap_owner_candidate;
grant select on blid_core_v1_test.account_links,blid_core_v1_test.identity_devices,blid_core_v1_test.device_approvals to blid_bootstrap_owner_candidate;
grant update(consumed_at) on blid_core_v1_test.device_approvals to blid_bootstrap_owner_candidate;
grant insert on blid_core_v1_test.identity_devices,blid_core_v1_test.device_events to blid_bootstrap_owner_candidate;
grant execute on function blid_core_v1_test.apply_device_approval(uuid),blid_core_v1_test.device_session_live(uuid,uuid),blid_core_v1_test.device_is_active(uuid,uuid) to blid_bootstrap_owner_candidate;
grant select on blid_call_test.enrolment_challenge_candidate,blid_call_test.enrolment_operator_candidate to blid_bootstrap_owner_candidate;
grant update(consumed_at) on blid_call_test.enrolment_challenge_candidate,blid_call_test.enrolment_operator_candidate to blid_bootstrap_owner_candidate;
grant insert on blid_call_test.p256_key_candidate to blid_bootstrap_owner_candidate;
grant execute on function blid_call_test.consume_enrolment_candidate(text,uuid,uuid,uuid,text),blid_call_test.consume_approved_candidate(text,uuid,uuid,uuid,text) to blid_bootstrap_owner_candidate;
create policy bootstrap_owner on blid_call_test.enrolment_challenge_candidate to blid_bootstrap_owner_candidate using(true) with check(true);
create policy bootstrap_owner on blid_call_test.enrolment_operator_candidate to blid_bootstrap_owner_candidate using(true) with check(true);
create policy bootstrap_owner on blid_call_test.p256_key_candidate for insert to blid_bootstrap_owner_candidate with check(true);
create policy bootstrap_owner on blid_core_v1_test.account_links for select to blid_bootstrap_owner_candidate using(true);
create policy bootstrap_owner on blid_core_v1_test.identity_devices to blid_bootstrap_owner_candidate using(true) with check(true);
create policy bootstrap_owner on blid_core_v1_test.device_approvals to blid_bootstrap_owner_candidate using(true) with check(true);
create policy bootstrap_owner on blid_core_v1_test.device_events for insert to blid_bootstrap_owner_candidate with check(true);
create function blid_call_test.bootstrap_session_candidate(u uuid,s uuid) returns boolean language sql security definer set search_path='' as $$ select blid_core_v1_test.device_session_live(u,s) $$;
revoke all on function blid_call_test.bootstrap_session_candidate(uuid,uuid) from public,anon,authenticated,service_role,blid_call_runtime;
grant execute on function blid_call_test.bootstrap_session_candidate(uuid,uuid) to blid_bootstrap_owner_candidate;
revoke execute on function blid_core_v1_test.device_session_live(uuid,uuid) from blid_bootstrap_owner_candidate;
grant create on schema blid_call_test to blid_bootstrap_owner_candidate;
alter function blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid) owner to blid_bootstrap_owner_candidate;
set local role blid_bootstrap_owner_candidate;
grant execute on function blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid) to postgres,blid_bootstrap_verifier_candidate;
reset role;
revoke create on schema blid_call_test from blid_bootstrap_owner_candidate;
do $$ declare u uuid:=gen_random_uuid(); s uuid:=gen_random_uuid(); d uuid:=gen_random_uuid(); a uuid:=gen_random_uuid(); b uuid; n text:=repeat('A',43); f text:=translate(rtrim(encode(sha256(convert_to('{"crv":"P-256","kty":"EC","x":"'||repeat('C',43)||'","y":"'||repeat('D',43)||'"}','UTF8')),'base64'),'='),'+/','-_'); t timestamptz:=clock_timestamp(); begin
insert into auth.users(id,email_confirmed_at,is_anonymous) values(u,t,false);
insert into auth.sessions(id,user_id,not_after) values(s,u,t+interval '1 hour');
insert into auth.refresh_tokens(token,user_id,session_id,revoked) values(gen_random_uuid()::text,u::text,s,false);
b:=(blid_core_v1_test.register_synthetic('NO_MATCH',gen_random_uuid())->>'blid')::uuid;
insert into blid_core_v1_test.account_links(account_id,blid) values(u,b);
insert into blid_core_v1_test.device_approvals(id,blid,device_token,operation,account_evidence,possession_evidence,issued_at,expires_at) values(a,b,d,'BOOTSTRAP',gen_random_uuid(),gen_random_uuid(),t,t+interval '60 seconds');
insert into blid_call_test.enrolment_challenge_candidate values(n,u,s,d,f,t,t+interval '60 seconds',null);
if blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,f,repeat('C',43),repeat('D',43),a) then raise exception 'missing approval accepted'; end if;
insert into blid_call_test.enrolment_operator_candidate values(n,t+interval '60 seconds',null,a);
if blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,repeat('Z',43),repeat('C',43),repeat('D',43),a) then raise exception 'wrong fingerprint accepted'; end if;
if blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,f,repeat('C',43),repeat('D',43),gen_random_uuid()) then raise exception 'wrong approval accepted'; end if;
if blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,f,'invalid',repeat('D',43),a) then raise exception 'invalid coordinate accepted'; end if;
if exists(select from blid_core_v1_test.identity_devices where device_token=d) or exists(select from blid_core_v1_test.device_approvals where id=a and consumed_at is not null) or exists(select from blid_call_test.enrolment_challenge_candidate where nonce=n and consumed_at is not null) or exists(select from blid_call_test.enrolment_operator_candidate where nonce=n and consumed_at is not null) then raise exception 'partial state'; end if;
if blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,f,repeat('E',43),repeat('D',43),a) then raise exception 'substituted coordinates accepted'; end if;
execute 'set local role blid_bootstrap_verifier_candidate';
if current_user <> 'blid_bootstrap_verifier_candidate' then raise exception 'role switch failed'; end if;
if not blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,f,repeat('C',43),repeat('D',43),a) then raise exception 'restricted bootstrap denied'; end if;
begin
insert into blid_call_test.p256_key_candidate(device,account_id,blid,x,y,fingerprint) values(d,u,b,repeat('C',43),repeat('D',43),f);
raise exception 'direct write permitted';
exception when insufficient_privilege then null; end;
execute 'reset role';
if not exists(select from blid_call_test.p256_key_candidate where device=d and account_id=u and blid=b) then raise exception 'key missing'; end if;
if blid_call_test.finish_bootstrap_candidate(n,u,s,d,b,f,repeat('C',43),repeat('D',43),a) then raise exception 'replay accepted'; end if;
end $$;
set local role blid_bootstrap_owner_candidate;
revoke execute on function blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid) from blid_bootstrap_verifier_candidate;
reset role;
revoke blid_bootstrap_owner_candidate,blid_bootstrap_verifier_candidate from postgres;
do $$ begin
if has_function_privilege('blid_bootstrap_verifier_candidate','blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid)','EXECUTE') then raise exception 'release hold failed'; end if;
if has_column_privilege('blid_bootstrap_owner_candidate','blid_call_test.enrolment_operator_candidate','approval_id','UPDATE') then raise exception 'approval mutation'; end if;
if has_column_privilege('blid_bootstrap_owner_candidate','blid_call_test.enrolment_challenge_candidate','fingerprint','UPDATE') then raise exception 'fingerprint mutation'; end if;
if not has_column_privilege('blid_bootstrap_owner_candidate','blid_call_test.enrolment_challenge_candidate','consumed_at','UPDATE') then raise exception 'consumption missing'; end if;
end $$;
select 'PASS' as result,15 as checks;
rollback;