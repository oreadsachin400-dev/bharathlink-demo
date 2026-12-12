-- REVIEW ONLY: synthetic registration decision contract, no live identity issuance.
begin;
create function pg_temp.registration_decision(outcome text, trusted_evidence boolean) returns text language sql immutable as $$
select case when trusted_evidence is not true then 'PENDING' when outcome='NO_MATCH' then 'ELIGIBLE' when outcome='EXACT_MATCH' then 'RECOVERY' when outcome='POSSIBLE_MATCH' then 'REVIEW' else 'PENDING' end
$$;
do $$ begin
if exists(select 1 from (values ('NO_MATCH',true,'ELIGIBLE'),('EXACT_MATCH',true,'RECOVERY'),('POSSIBLE_MATCH',true,'REVIEW'),('UNKNOWN',true,'PENDING'),('UNAVAILABLE',true,'PENDING'),('NO_MATCH',false,'PENDING'),('NO_MATCH',null::boolean,'PENDING'),(null::text,true,'PENDING'),('INVALID',true,'PENDING')) v(o,t,e) where pg_temp.registration_decision(o,t) is distinct from e) then raise exception 'decision mismatch'; end if;
end $$;
select 'PASS: 9 synthetic decision cases' as result;
rollback;