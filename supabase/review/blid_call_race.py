"""Offline PostgreSQL fixture only. Use a private Unix socket, two open transactions and no committed rows."""
from pathlib import Path
import sys
from pg8000.native import Connection
from pg8000.exceptions import DatabaseError

socket=str(Path(sys.argv[1]).resolve())
assert Path(socket).is_socket()
a,b=[Connection('postgres',unix_sock=socket) for _ in range(2)]
try:
    for conn in (a,b):
        conn.run('begin')
        conn.run("set local lock_timeout='2s'")
        conn.run("""insert into blid_core_v1_test.identities(synthetic_subject)
                    values(gen_random_uuid()),(gen_random_uuid())""")
    change="""insert into blid_call_test.authority(org,holder,issuer,designation,dept,scope,expires)
    select id,people[1],people[2],'ADMIN',dept,'ADMIN',now()+interval '1 minute'
    from blid_call_test.org cross join
    (select array_agg(blid) as people from blid_core_v1_test.identities
     where xmin::text=pg_current_xact_id()::text) fixtures
    where name='TEST River Bank' returning id"""
    assert len(a.run(change))==1
    try:
        b.run(change)
        raise AssertionError('two changes accepted')
    except DatabaseError as error:
        assert error.args[0]['C']=='55P03' and error.args[0]['M']=='BUSY',error
    print('PASS simultaneous authority writers on one organisation, BUSY')
finally:
    for conn in (a,b):
        conn.run('rollback')
        conn.close()
