-- kyc_ledger_test.consume_nonissuance(p_account uuid, p_challenge uuid, p_evidence uuid, p_decision text) [pg_get_functiondef] definition SHA256 1221f224f7bc4a809e0fdeda6feb3223f3490efc9fa395fe065a6329bb8e6748
CREATE OR REPLACE FUNCTION kyc_ledger_test.consume_nonissuance(p_account uuid, p_challenge uuid, p_evidence uuid, p_decision text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$ declare n int; begin if p_account is null or p_challenge is null or p_evidence is null or p_decision is null or p_decision not in ('EXACT_MATCH','POSSIBLE_MATCH','UNKNOWN','UNAVAILABLE') then raise exception 'Invalid synthetic input'; end if; update kyc_ledger_test.challenges set consumed_at=clock_timestamp() where id=p_challenge and account_id=p_account and consumed_at is null and expires_at>clock_timestamp(); get diagnostics n=row_count; if n<>1 then return 'CHALLENGE_REJECTED'; end if; insert into kyc_ledger_test.evidence(provider,evidence_id,challenge_id) values('SYNTHETIC_TEST_ONLY',p_evidence,p_challenge); return case p_decision when 'EXACT_MATCH' then 'SECURE_RECOVERY_REQUIRED' when 'POSSIBLE_MATCH' then 'HUMAN_REVIEW' else 'PENDING' end; end $function$;


-- kyc_ledger_test.consume_synthetic(p_account uuid, p_challenge uuid, p_evidence uuid, p_subject uuid) [pg_get_functiondef] definition SHA256 9ee685d754afb0c193b2582ef264f08e81bc6d931194e54cfe506accfdd66886
CREATE OR REPLACE FUNCTION kyc_ledger_test.consume_synthetic(p_account uuid, p_challenge uuid, p_evidence uuid, p_subject uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$ declare n int; result jsonb; begin if p_account is null or p_challenge is null or p_evidence is null or p_subject is null then raise exception 'Missing synthetic input'; end if; update kyc_ledger_test.challenges set consumed_at=clock_timestamp() where id=p_challenge and account_id=p_account and consumed_at is null and expires_at>clock_timestamp(); get diagnostics n=row_count; if n<>1 then return jsonb_build_object('action','CHALLENGE_REJECTED'); end if; insert into kyc_ledger_test.evidence(provider,evidence_id,challenge_id) values('SYNTHETIC_TEST_ONLY',p_evidence,p_challenge); result:=blid_core_v1_test.register_synthetic('NO_MATCH',p_subject); return result; end $function$;


