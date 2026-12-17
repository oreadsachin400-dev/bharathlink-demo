import sys,time,secrets
from pathlib import Path
from uuid import uuid4
from concurrent.futures import ThreadPoolExecutor
import psycopg
host=sys.argv[1]
assert host.startswith('/tmp/bl195.') and Path(host).stat().st_mode & 0o777 == 0o700
def connect():
    return psycopg.connect(host=host,user='fixture195',dbname='postgres',autocommit=True,options='-c statement_timeout=12000')
a,b=connect(),connect()
for name in ('session.sql','integrate.sql'):
    a.execute(Path(__file__).with_name(name).read_text())
def check(label,ok):
    assert ok,label
    print('PASS',label,flush=True)
def seed():
    sid,account,subject,evidence=uuid4(),uuid4(),uuid4(),uuid4()
    token=secrets.token_urlsafe(32)
    a.execute("insert into gate195.sessions values(%s,%s,sha256(convert_to(%s,'UTF8')),clock_timestamp()+interval '1 hour',true)",(sid,account,token))
    a.execute("insert into auth212.sessions values(%s,%s,clock_timestamp()+interval '1 hour',true)",(sid,account))
    a.execute("insert into auth212.refresh_tokens values(%s,%s,false)",(uuid4(),sid))
    nonce=a.execute('select gate195.start(%s)',(token,)).fetchone()[0]
    a.execute("select gate195.attest(%s,%s,%s,%s,'NO_MATCH',%s,clock_timestamp()+interval '60 seconds')",(account,sid,nonce,evidence,subject))
    return token,nonce,sid,account,subject
def finish(r,exp):
    try:
        return b.execute('select gate195.finish212(%s,%s,%s)',(r[0],r[1],exp)).fetchone()[0]['action']
    except psycopg.errors.RaiseException as e:
        return e.diag.message_primary
def deadline(seconds):
    return a.execute("select clock_timestamp()+%s*interval '1 second'",(seconds,)).fetchone()[0]
r=seed()
check('integrated valid authority issues BLID',finish(r,deadline(60))=='ISSUED_TEST_BLID')
r=seed()
a.execute('update auth212.refresh_tokens set revoked=true where sid=%s',(r[2],))
check('integrated revoked authority denied',finish(r,deadline(60))=='authority denied')
r=seed()
exp=deadline(5)
with ThreadPoolExecutor(max_workers=1) as pool:
    with a.transaction():
        a.execute('lock table gate195.routes in access exclusive mode')
        future=pool.submit(finish,r,exp)
        until=time.monotonic()+3
        while time.monotonic()<until:
            if a.info.backend_pid in a.execute('select pg_blocking_pids(%s)',(b.info.backend_pid,)).fetchone()[0]: break
            time.sleep(.02)
        else: raise AssertionError('expected route lock')
        check('confirmed final write blocked before claim expiry',time.time()<exp.timestamp())
        time.sleep(max(0,exp.timestamp()-time.time()+.2))
    check('final claim expiry denies issuance',future.result()=='authority expired')
check('expiry rolls back identity link ledger and route',a.execute("""select
 not exists(select from blid_core_v1_test.identities where synthetic_subject=%s)
 and not exists(select from blid_core_v1_test.account_links where account_id=%s)
 and not exists(select from kyc_ledger_test.evidence where challenge_id=%s)
 and not exists(select from gate195.routes where challenge=%s)
 and exists(select from kyc_ledger_test.challenges where id=%s and consumed_at is null)
 """,(r[4],r[3],r[1],r[1],r[1])).fetchone()[0])
check('fresh trusted claim retries after rollback',finish(r,deadline(60))=='ISSUED_TEST_BLID')
