-- REVIEW ONLY. Apply only inside an isolated rollback transaction.
-- Previously tested: seven assertions, sequential synthetic nonissuance.
alter table kyc_ledger_test.challenges add column review_session_id uuid references auth.sessions(id);
create function kyc_ledger_test.review_consume(a uuid,s uuid,c uuid,e uuid,d text) returns text language plpgsql set search_path='' as $$ begin
if not blid_core_v1_test.device_session_live(a,s) then return 'SESSION_REJECTED'; end if;
perform 1 from kyc_ledger_test.challenges where id=c and account_id=a and review_session_id=s and consumed_at is null and expires_at>clock_timestamp() for update nowait;
if not found then return 'CHALLENGE_REJECTED'; end if;
return kyc_ledger_test.consume_nonissuance(a,c,e,d);
exception when lock_not_available or unique_violation then return 'REJECTED'; end $$;
revoke all on function kyc_ledger_test.review_consume(uuid,uuid,uuid,uuid,text) from public,anon,authenticated,service_role;
-- No provider adapter or issuance permission. Trusted server must derive all inputs.
-- Independent concurrency, account revocation locking, session deletion lifecycle,
-- and provider authentication integration remain pending. Do not deploy as-is.
