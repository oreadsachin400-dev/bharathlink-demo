from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from issuance161 import IssuancePolicy
import sys,time,secrets
from pathlib import Path
from uuid import uuid4
import psycopg,jwt
from cryptography.hazmat.primitives.asymmetric import ec

from signature import ISSUER
host=sys.argv[1]
assert host.startswith('/tmp/bl195.') and Path(host).stat().st_mode & 0o777 == 0o700
db=psycopg.connect(host=host,user='fixture195',dbname='postgres',autocommit=True)
for name in ('session.sql','claims.sql','integrate.sql'):
    db.execute(Path(__file__).with_name(name).read_text())
key=ec.generate_private_key(ec.SECP256R1())
keys={'test':key.public_key()}
def seed(subject=None):
    sid,account,evidence=uuid4(),uuid4(),uuid4()
    subject=subject or uuid4()
    bearer=secrets.token_urlsafe(32)
    db.execute("insert into gate195.sessions values(%s,%s,sha256(convert_to(%s,'UTF8')),clock_timestamp()+interval '1 hour',true)",(sid,account,bearer))
    db.execute("insert into auth212.sessions values(%s,%s,clock_timestamp()+interval '1 hour',true)",(sid,account))
    db.execute("insert into auth212.refresh_tokens values(%s,%s,false)",(uuid4(),sid))
    nonce=db.execute('select gate195.start(%s)',(bearer,)).fetchone()[0]
    db.execute("select gate195.attest(%s,%s,%s,%s,'NO_MATCH',%s,clock_timestamp()+interval '60 seconds')",(account,sid,nonce,evidence,subject))
    now=int(time.time())
    claims=dict(iss=ISSUER,aud='authenticated',role='authenticated',is_anonymous=False,iat=now,exp=now+60,sub=str(account),session_id=str(sid))
    return bearer,nonce,claims,subject

db.execute(Path(__file__).with_name('roles.sql').read_text())
db.execute("""
create role issuer161 login noinherit nosuperuser nocreatedb nocreaterole nobypassrls;
grant connect on database postgres to issuer161;
grant verifier212 to issuer161;
revoke execute on function gate195.finish(text,uuid) from gateway195;
""")
def connect():
    return psycopg.connect(host=host,user='issuer161',dbname='postgres',autocommit=True,options='-c statement_timeout=9000')
def check(name,value):
    if not value: raise AssertionError(name)
    print("PASS",name)
def signed(r,kid='test',private=key):
    return jwt.encode(r[2],private,algorithm='ES256',headers={'kid':kid})
def rejected(fn,expected):
    try: fn()
    except expected: return True
    return False
def count(r):
    return db.execute("select count(*) from blid_core_v1_test.account_links where account_id=%s",(r[2]['sub'],)).fetchone()[0]
def wait(client):
    until=time.monotonic()+3
    while time.monotonic()<until:
        if db.info.backend_pid in db.execute("select pg_blocking_pids(%s)",(client.info.backend_pid,)).fetchone()[0]: return True
        time.sleep(.015)
    return False
with TemporaryDirectory() as tmp, connect() as client, ThreadPoolExecutor(max_workers=2) as pool:
    p=IssuancePolicy(Path(tmp)/'keys.sqlite')
    def issue(r,token):return p.finish(client,token,r[0],r[1])
    check("dedicated login lacks direct ledger access",rejected(lambda:client.execute("select * from kyc_ledger_test.evidence"),psycopg.errors.InsufficientPrivilege))
    check("legacy gateway cannot bypass signing policy",not db.execute("select has_function_privilege('gateway195','gate195.finish(text,uuid)','execute')").fetchone()[0])
    one=seed()
    check("no issuance before trusted snapshot",rejected(lambda:issue(one,signed(one)),ValueError))
    p.install(1,keys,ttl=2)
    with db.transaction():
        db.execute("lock table gate195.routes in access exclusive mode")
        future=pool.submit(issue,one,signed(one))
        check("issuance blocked inside final route write",wait(client))
        time.sleep(2.1)
    check("policy expiry inside transaction aborts",rejected(future.result,ValueError))
    check("expiry restores challenge evidence identity and link",count(one)==0 and db.execute("""
     select consumed_at is null and not exists(select from kyc_ledger_test.evidence where challenge_id=%s)
       and not exists(select from blid_core_v1_test.identities where synthetic_subject=%s)
     from kyc_ledger_test.challenges where id=%s""",(one[1],one[3],one[1])).fetchone()[0])
    p.install(2,keys)
    successor=ec.generate_private_key(ec.SECP256R1())
    replacement={'next':successor.public_key()}
    with db.transaction():
        db.execute("lock table gate195.routes in access exclusive mode")
        future=pool.submit(issue,one,signed(one))
        check("retry reaches restricted transaction",wait(client))
        check("rotation lock unavailable until commit",not p._lock.acquire(blocking=False))
    p.install(3,replacement)
    check("prior issuance serialized before rotation",future.result()['action']=='ISSUED_TEST_BLID' and count(one)==1)
    two=seed()
    check("retired key cannot issue after cutover",rejected(lambda:issue(two,signed(two)),ValueError) and count(two)==0)
    check("successor issues after cutover",issue(two,signed(two,'next',successor))['action']=='ISSUED_TEST_BLID')
    check("transaction does not retain elevated role",client.execute('select current_user').fetchone()[0]=='issuer161')
    p.close()
    p=IssuancePolicy(Path(tmp)/'keys.sqlite')
    three=seed(one[3])
    check("restart refuses issuance without refresh",rejected(lambda:issue(three,signed(three,'next',successor)),ValueError))
    check("retired signing key cannot be reinstalled",rejected(lambda:p.install(4,keys),ValueError))
    p.install(5,replacement)
    result=issue(three,signed(three,'next',successor))
    check("refreshed policy preserves recovery-only duplicate route",result['action']=='SECURE_RECOVERY_REQUIRED' and 'blid' not in result and count(three)==0)
    p.close()
