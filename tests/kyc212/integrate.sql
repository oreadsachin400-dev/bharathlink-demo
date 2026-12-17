-- Disposable fixture only. Existing gateway bearer remains required.
create function gate195.finish212(token text,nonce uuid,p_claim_exp timestamptz) returns jsonb
language plpgsql security definer set search_path='' as $$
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
