-- Disposable review only. Not a live migration.
begin;
do $$ begin
 if current_database() <> 'target_fixture' then raise exception 'disposable fixture required'; end if;
end $$;
create table blid_call_test.pending_public_key_candidate(
 nonce text primary key references blid_call_test.enrolment_challenge_candidate(nonce),
 x text not null check(x ~ '^[A-Za-z0-9_-]{43}$'),
 y text not null check(y ~ '^[A-Za-z0-9_-]{43}$')
);
alter table blid_call_test.pending_public_key_candidate enable row level security;
revoke all on blid_call_test.pending_public_key_candidate from public,anon,authenticated,service_role,blid_call_runtime,blid_bootstrap_verifier_candidate;
create function blid_call_test.pending_public_key_guard_candidate() returns trigger
language plpgsql set search_path='' as $$
begin
 if tg_op='UPDATE' then raise exception 'immutable pending key' using errcode='23514'; end if;
 if not exists(select 1 from blid_call_test.enrolment_challenge_candidate c
 where c.nonce=new.nonce and c.consumed_at is null and c.expires_at>clock_timestamp()
 and c.fingerprint=translate(rtrim(encode(sha256(convert_to('{"crv":"P-256","kty":"EC","x":"'||new.x||'","y":"'||new.y||'"}','UTF8')),'base64'),'='),'+/','-_'))
 then raise exception 'pending key mismatch' using errcode='23514'; end if;
 return new;
end $$;
revoke all on function blid_call_test.pending_public_key_guard_candidate() from public,anon,authenticated,service_role,blid_call_runtime,blid_bootstrap_verifier_candidate;
create trigger pending_public_key_guard before insert or update on blid_call_test.pending_public_key_candidate
for each row execute function blid_call_test.pending_public_key_guard_candidate();
-- No runtime grants. Cryptographic point validation remains in trusted verifier.
commit;
