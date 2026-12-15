"""Offline only. Pass a PostgreSQL 17 bin directory. No existing server is used."""
from pathlib import Path
import subprocess
import sys
import tempfile
from pg8000.native import Connection
from pg8000.exceptions import DatabaseError

root = Path(__file__).resolve().parents[1]
migration = (root / 'sql/blid_call_phase2a_test.sql').read_text()
sim = (root / 'sql/blid_sim_phase1d_test.sql').read_text()
baseline = (root / 'review/blid_call_baseline.sql').read_text()


def fixture(run):
    run("""begin;
    create role anon; create role authenticated; create role service_role;
    create schema extensions; create extension pgcrypto schema extensions;
    create schema blid_core_v1_test; create schema blid_sim_test;
    create table blid_core_v1_test.identities(blid uuid primary key);
    create table blid_core_v1_test.account_links(id uuid);
    create table blid_core_v1_test.identity_devices(id uuid);
    create table blid_core_v1_test.device_events(id uuid);
    create table blid_core_v1_test.mobile_bindings(id uuid);
    create table blid_core_v1_test.android_run(recovery uuid,phase int);
    create table blid_core_v1_test.recovery_requests(id uuid,status text);
    create table public.existing(id int primary key, value text);
    create table public.pg_toast_999(id int);
    """)
    run(sim[sim.index('create table blid_sim_test.nonces'):sim.index('create table blid_sim_test.links')])
    # Reproduce the original relations projection independently of the new checker.
    run("""create temp view legacy as
      select c.oid,c.relname,c.relnamespace,c.relowner,c.relacl,c.relrowsecurity,c.relforcerowsecurity
      from pg_class c join pg_namespace n on n.oid=c.relnamespace
      where n.nspname !~ '^pg_(toast_)?temp_' and n.nspname <> 'blid_call_test';
      create temp table old_rows as select * from legacy;""")


def exercise(run):
    fixture(run)
    # Unit-test just the catalogue and comparison code. No hosted recovery
    # fingerprint, role bootstrap, API, rehearsal bundle or auth data here.
    run(baseline.split("do $checkpoint$")[0])
    run(baseline[baseline.index("create function pg_temp.assert_preserved"):])
    run('select pg_temp.assert_preserved(true)')
    run('savepoint before_tables')
    run(migration[migration.index('create schema blid_call_test;'):migration.index('-- Only the fresh gateway')])
    old_delta = run("select * from legacy except select * from old_rows")
    assert not run("select * from old_rows except select * from legacy")
    links = run("""select p.relname,t.oid,i.oid,d.deptype,
        array_agg(distinct e.deptype) from pg_class p
        join pg_class t on t.oid=p.reltoastrelid
        join pg_index x on x.indrelid=t.oid join pg_class i on i.oid=x.indexrelid
        join pg_depend d on d.objid=t.oid and d.classid='pg_class'::regclass
          and d.refclassid='pg_class'::regclass and d.refobjid=p.oid
        join pg_depend e on e.objid=i.oid and e.classid='pg_class'::regclass
          and e.refclassid='pg_class'::regclass and e.refobjid=t.oid
        where p.relnamespace='blid_call_test'::regnamespace group by 1,2,3,4 order by 1""")
    assert [r[0] for r in links] == ['authority','calls','log','nonces','org','secret']
    assert len(old_delta)==12 and {r[0] for r in old_delta} == {oid for r in links for oid in r[1:3]}
    print('Legacy mismatch, exact TOAST dependency chains:', links)
    print('New attribution:',run('select category,count(*) from phase2a_expected group by category'))
    run('select pg_temp.assert_preserved(false)')

    def reject(sql, *needles, restored=False):
        run('savepoint negative')
        if sql:
            run(sql)
        try:
            run('select pg_temp.assert_preserved('+str(restored).lower()+')')
        except DatabaseError as exc:
            detail=exc.args[0]
            assert detail['C']=='P0001' and all(n in detail['M'] for n in needles),detail
            print('PASS rejected',sql or 'new objects during restoration')
        else:
            raise AssertionError('missed '+sql)
        finally:
            run('rollback to savepoint negative')

    reject('','ADDED','pg_toast',restored=True)
    reject('create table public.extra(payload text)','ADDED','extra','pg_toast')
    reject('create table blid_call_test.extra(id int)','ADDED','extra')
    reject('create index surprise on blid_call_test.org(branch)','ADDED','surprise')
    reject('create index extra on public.existing(value)','ADDED','extra')
    reject('drop table public.pg_toast_999','REMOVED','pg_toast_999')
    reject('drop table public.existing','REMOVED','pg_toast','existing_pkey')
    reject('alter table public.existing rename to renamed','MODIFIED','existing','renamed')
    reject('alter table public.existing set schema blid_call_test','MODIFIED','existing','blid_call_test')
    reject('alter table public.existing owner to authenticated','MODIFIED','relowner','existing')
    reject('grant select on public.existing to anon','MODIFIED','relacl','anon')
    reject('alter table public.existing enable row level security','MODIFIED','relrowsecurity')
    reject('alter table public.existing force row level security','MODIFIED','relforcerowsecurity')
    reject('create policy changed on public.existing for select using(true)','policies')
    reject('grant select(value) on public.existing to anon','columns')
    reject('drop index blid_call_test.org_normal','Incomplete Phase 2A')
    run('select pg_temp.assert_preserved(false)')
    run('rollback to savepoint before_tables')
    run('select pg_temp.assert_preserved(true)')
    assert not run('select * from phase2a_relation_diff')
    print('PASS exact restoration')


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix='bl2a-', dir='/tmp') as folder:
        data = Path(folder) / 'data'
        def pg(tool, *args):
            subprocess.run([binary / tool, '-D', data, *args], check=True, stdout=subprocess.DEVNULL)
        pg('initdb', '-U', 'postgres', '-A', 'trust', '--locale=C', '-E', 'UTF8')
        pg('pg_ctl', '-l', folder+'/log', '-o', f"-h '' -k {folder}", '-w', 'start')
        try:
            c = Connection('postgres', unix_sock=folder+'/.s.PGSQL.5432')
            try:
                print(c.run('show server_version'))
                exercise(c.run)
            finally:
                c.run('rollback')
                c.close()
        finally:
            pg('pg_ctl', '-m', 'fast', '-w', 'stop')


if __name__ == '__main__':
    main()
