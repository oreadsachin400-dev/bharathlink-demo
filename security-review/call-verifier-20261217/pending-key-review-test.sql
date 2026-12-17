begin;
do $test$
declare n text:=repeat('A',43); x text:=repeat('C',43); y text:=repeat('D',43); f text; t timestamptz:=clock_timestamp(); r text;
begin
 if current_database()<>'target_fixture' then raise exception 'disposable fixture required'; end if;
 f:=translate(rtrim(encode(sha256(convert_to('{"crv":"P-256","kty":"EC","x":"'||x||'","y":"'||y||'"}','UTF8')),'base64'),'='),'+/','-_');
 insert into blid_call_test.enrolment_challenge_candidate values(n,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),f,t,t+interval '60 seconds',null);
 begin
  insert into blid_call_test.pending_public_key_candidate values(n,repeat('E',43),y);
  raise exception 'substitution accepted';
 exception when check_violation then null; end;
 insert into blid_call_test.pending_public_key_candidate values(n,x,y);
 begin
  update blid_call_test.pending_public_key_candidate set x=repeat('E',43) where nonce=n;
  raise exception 'mutation accepted';
 exception when check_violation then null; end;
 begin
  insert into blid_call_test.pending_public_key_candidate values(n,x,y);
  raise exception 'duplicate accepted';
 exception when unique_violation then null; end;
 foreach r in array array['anon','authenticated','service_role','blid_call_runtime','blid_bootstrap_verifier_candidate'] loop
  if has_table_privilege(r,'blid_call_test.pending_public_key_candidate','SELECT,INSERT,UPDATE,DELETE') then raise exception 'unexpected privilege: %',r; end if;
 end loop;
 if not exists(select 1 from pg_class where oid='blid_call_test.pending_public_key_candidate'::regclass and relrowsecurity) then raise exception 'RLS disabled'; end if;
end $test$;
select 'PASS pending key storage regression';
rollback;
