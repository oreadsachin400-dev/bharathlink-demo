import sys,time
from uuid import uuid4
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import psycopg
host=sys.argv[1]
assert host.startswith('/tmp/bl195.') and Path(host).stat().st_mode & 0o777 == 0o700
def connect():
    return psycopg.connect(host=host,user='fixture195',dbname='postgres',autocommit=True,options='-c statement_timeout=10000')
a,b=connect(),connect()
a.execute(Path(__file__).with_name('session.sql').read_text())
sid,account,token=uuid4(),uuid4(),uuid4()
a.execute("insert into auth212.sessions values(%s,%s,clock_timestamp()+interval '1 hour',true)",(sid,account))
a.execute("insert into auth212.refresh_tokens values(%s,%s,false)",(token,sid))
def live(db=b,s=sid,u=account,exp="clock_timestamp()+interval '1 minute'"):
    return db.execute("select auth212.lock_live(%s,%s,"+exp+")",(s,u)).fetchone()[0]
def check(name,value):
    assert value,name
    print("PASS",name,flush=True)
check("live bound session",live())
check("wrong account denied",not live(u=uuid4()))
check("unknown session denied",not live(s=uuid4()))
check("expired claim denied",not live(exp="clock_timestamp()-interval '1 second'"))
check("infinite claim denied",not live(exp="'infinity'::timestamptz"))
check("null claim denied",not live(exp="null::timestamptz"))
with ThreadPoolExecutor(max_workers=1) as pool:
    with a.transaction():
        a.execute("update auth212.refresh_tokens set revoked=true where id=%s",(token,))
        future=pool.submit(live)
        until=time.monotonic()+3
        while time.monotonic()<until:
            if a.info.backend_pid in a.execute("select pg_blocking_pids(%s)",(b.info.backend_pid,)).fetchone()[0]: break
            time.sleep(.02)
        else: raise AssertionError("expected lock wait")
        check("confirmed refresh revocation lock wait",True)
    check("revocation winner denied",not future.result())
a.execute("update auth212.refresh_tokens set revoked=false where id=%s",(token,))
a.execute("update auth212.sessions set active=false where sid=%s",(sid,))
check("inactive session denied",not live())
a.execute("update auth212.sessions set active=true,expires=clock_timestamp()-interval '1 second' where sid=%s",(sid,))
check("expired session denied",not live())
