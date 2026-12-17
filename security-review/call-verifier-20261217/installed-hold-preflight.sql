-- TEST only. Read-only preflight, no grants or fixture creation.
begin read only;
do $$
declare f regprocedure := to_regprocedure('blid_call_test.finish_bootstrap_candidate(text,uuid,uuid,uuid,uuid,text,text,text,uuid)');
r text;
begin
if f is null then raise exception 'candidate missing'; end if;
foreach r in array array['anon','authenticated','service_role','blid_bootstrap_verifier_candidate'] loop
 if has_function_privilege(r,f,'EXECUTE') then raise exception 'release hold violated: %',r; end if;
 if has_function_privilege(r,'public.blid_test_call_v1(uuid,text,uuid,text,uuid,text)','EXECUTE') then raise exception 'calling hold violated: %',r; end if;
end loop;
if not exists(select 1 from pg_proc p join pg_roles o on o.oid=p.proowner where p.oid=f and p.prosecdef and o.rolname='blid_bootstrap_owner_candidate') then raise exception 'unexpected function owner or mode'; end if;
if not exists(select 1 from pg_roles where rolname='blid_bootstrap_verifier_candidate' and not rolcanlogin and not rolsuper and not rolbypassrls and not rolcreaterole and not rolcreatedb and not rolreplication and not rolinherit) then raise exception 'unsafe verifier role'; end if;
if exists(select 1 from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='blid_call_test' and c.relkind in ('r','p') and not c.relrowsecurity) then raise exception 'RLS missing'; end if;
end $$;
select 'PASS: installed hold preflight' as result;
rollback;
