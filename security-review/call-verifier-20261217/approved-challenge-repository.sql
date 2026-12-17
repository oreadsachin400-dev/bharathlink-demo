-- TEST candidate only. Apply after pending-key-review.sql.
begin;
do $$ begin if current_database()<>'target_fixture' then raise exception 'disposable fixture required'; end if; end $$;
grant select on blid_call_test.pending_public_key_candidate to blid_bootstrap_owner_candidate;
create policy bootstrap_owner on blid_call_test.pending_public_key_candidate
 for select to blid_bootstrap_owner_candidate using(true);
create function blid_call_test.read_approved_challenge_candidate(n text,u uuid,s uuid)
returns table(nonce text,account text,session text,device text,blid text,approval text,
 fingerprint text,"issuedAt" bigint,"expiresAt" bigint,"approvalExpiresAt" bigint,
 consumed boolean,approved boolean,"publicKey" jsonb)
language sql security definer set search_path=''
as $$
 select c.nonce,c.account_id::text,c.session_id::text,c.device_id::text,l.blid::text,a.approval_id::text,
 c.fingerprint,floor(extract(epoch from c.issued_at)*1000)::bigint,
 floor(extract(epoch from c.expires_at)*1000)::bigint,
 floor(extract(epoch from least(a.expires_at,p.expires_at))*1000)::bigint,
 false,true,jsonb_build_object('kty','EC','crv','P-256','x',k.x,'y',k.y)
 from blid_call_test.enrolment_challenge_candidate c
 join blid_call_test.enrolment_operator_candidate a on a.nonce=c.nonce
 join blid_call_test.pending_public_key_candidate k on k.nonce=c.nonce
 join blid_core_v1_test.account_links l on l.account_id=c.account_id
 join blid_core_v1_test.device_approvals p on p.id=a.approval_id and p.blid=l.blid and p.device_token=c.device_id
 where c.nonce=n and c.account_id=u and c.session_id=s
 and c.consumed_at is null and a.consumed_at is null and p.consumed_at is null
 and p.operation='BOOTSTRAP' and c.issued_at<=statement_timestamp()
 and p.issued_at<=statement_timestamp() and c.expires_at>statement_timestamp()
 and a.expires_at>statement_timestamp() and p.expires_at>statement_timestamp()
 and blid_call_test.bootstrap_session_candidate(c.account_id,c.session_id)
$$;
alter function blid_call_test.read_approved_challenge_candidate(text,uuid,uuid) owner to blid_bootstrap_owner_candidate;
revoke all on function blid_call_test.read_approved_challenge_candidate(text,uuid,uuid) from public,anon,authenticated,service_role,blid_call_runtime;
grant execute on function blid_call_test.read_approved_challenge_candidate(text,uuid,uuid) to blid_bootstrap_verifier_candidate;
commit;
