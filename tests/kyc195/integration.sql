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
language plpgsql security definer set search_path='' as $$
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
language plpgsql security definer set search_path='' as $$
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

create function gate195.finish(token text,nonce uuid) returns jsonb
language plpgsql security definer set search_path='' as $$
declare s gate195.sessions; v gate195.verified; c kyc_ledger_test.challenges;
 result jsonb; action text; decision text;
begin
 s:=gate195.auth(token);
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
 return result;
end$$;
revoke all on all functions in schema gate195,kyc_ledger_test from public,anon,authenticated,service_role;
revoke all on all tables in schema gate195,kyc_ledger_test,blid_core_v1_test from public,anon,authenticated,service_role,gateway195,verifier195;
grant usage on schema gate195 to gateway195,verifier195;
grant execute on function gate195.start(text),gate195.finish(text,uuid) to gateway195;
grant execute on function gate195.attest(uuid,uuid,uuid,uuid,text,uuid,timestamptz) to verifier195;
