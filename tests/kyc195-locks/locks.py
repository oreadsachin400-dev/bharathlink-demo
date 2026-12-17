"""Additional race tests, each using a separate PostgreSQL connection per actor."""
import sys, secrets, time
from uuid import uuid4
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from adapter import submit, canonical

host=sys.argv[1]
assert host.startswith('/tmp/bl195.') and Path(host).stat().st_mode & 0o777 == 0o700
def db(role):
    return psycopg.connect(host=host,user=role,dbname='postgres',autocommit=True,options='-c statement_timeout=12000')
admin, gateway, verifier = map(db,('fixture195','gateway195','verifier195'))
signer=Ed25519PrivateKey.generate()
def check(name,condition):
    if not condition: raise AssertionError(name)
    print('PASS',name)

def challenge():
    account,sid,token=uuid4(),uuid4(),secrets.token_urlsafe(32)
    admin.execute("insert into gate195.sessions values(%s,%s,sha256(convert_to(%s,'UTF8')),now()+interval '1 hour',true)",(sid,account,token))
    nonce=gateway.execute("select gate195.start(%s)",(token,)).fetchone()[0]
    return token,dict(provider='SYNTHETIC_TEST_ONLY',purpose='BLID/TEST/195/registration',
        account=str(account),sid=str(sid),challenge=str(nonce),subject=str(uuid4()),outcome='NO_MATCH',
        evidence=str(uuid4()),deadline=int(time.time())+60)

def sign(db,row):
    submit(db,signer.public_key(),row,signer.sign(canonical(row)))

def attempt(token,row):
    try:
        gateway.execute('select gate195.finish(%s,%s)',(token,row['challenge']))
    except psycopg.errors.RaiseException as exc:
        return exc.diag.message_primary
    return 'accepted'

def confirmed_wait():
    end=time.monotonic()+3
    while time.monotonic()<end:
        if admin.info.backend_pid in admin.execute('select pg_blocking_pids(%s)',(gateway.info.backend_pid,)).fetchone()[0]:
            return True
        time.sleep(.02)
    return False

with ThreadPoolExecutor(max_workers=2) as workers:
    token,record=challenge()
    record['deadline']=int(time.time())+5
    sign(verifier,record)
    with admin.transaction():
        # Block the final route write after identity, link and evidence creation.
        admin.execute('lock table gate195.routes in access exclusive mode')
        result=workers.submit(attempt,token,record)
        check('confirmed route write lock before signed evidence expiry',confirmed_wait() and time.time()<record['deadline'])
        time.sleep(max(0,record['deadline']-time.time()+.15))
    check('expiry during final write denies issuance',result.result()=='expired')
    check('no partial registration after lock expiry',admin.execute("""
      select not exists(select from blid_core_v1_test.identities)
         and not exists(select from blid_core_v1_test.account_links)
         and not exists(select from gate195.routes)
         and not exists(select from kyc_ledger_test.evidence)
         and not exists(select from kyc_ledger_test.challenges where consumed_at is not null)
    """).fetchone()[0])
    t,r=challenge()
    sign(verifier,r)
    with admin.transaction():
        admin.execute("update gate195.sessions set active=false where sid=%s",(r['sid'],))
        result=workers.submit(attempt,t,r)
        check('registration waits for uncommitted revocation',confirmed_wait())
    check('revocation winner denies blocked registration',result.result()=='session denied')
    first,second=challenge()[1],challenge()[1]
    second['evidence']=first['evidence']
    barrier=Barrier(2)
    def compete(row):
        with db('verifier195') as v:
            barrier.wait(timeout=5)
            try: sign(v,row)
            except psycopg.errors.UniqueViolation: return False
            return True
    check('concurrent attestors cannot bind one evidence ID twice',sum(workers.map(compete,[first,second]))==1)
