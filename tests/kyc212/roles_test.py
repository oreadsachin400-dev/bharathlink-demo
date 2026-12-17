import sys,time,secrets
from pathlib import Path
from uuid import uuid4
import psycopg,jwt
from cryptography.hazmat.primitives.asymmetric import ec
from gateway import finish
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
def call(r,claims=None,k=key):
    token=jwt.encode(claims or r[2],k,algorithm='ES256',headers={'kid':'test'})
    return finish(db,token,r[0],r[1],keys)
def deny(label,r,claims=None,k=key):
    try: call(r,claims,k)
    except (ValueError,jwt.PyJWTError,psycopg.errors.RaiseException):
        print('PASS',label,flush=True)
        return
    raise AssertionError(label)
db.execute(Path(__file__).with_name('roles.sql').read_text())
r=seed()
from psycopg.types.json import Jsonb
for role in ('anon','authenticated','service_role','gateway195','verifier212'):
    db.execute('set role '+role)
    try:
        for sql,args in [
            ('select gate195.finish212(%s,%s,to_timestamp(%s))',(r[0],r[1],r[2]['exp'])),
            ('select * from gate195.sessions',()),
            ('select auth212.claims_live(%s)',(Jsonb(r[2]),))]:
            try: db.execute(sql,args)
            except psycopg.errors.InsufficientPrivilege: print('PASS',role,'restricted operation denied',flush=True)
            else: raise AssertionError(role+' unexpected privilege')
        if role!='verifier212':
            try: db.execute('select gate195.verified_finish212(%s,%s,%s)',(Jsonb(r[2]),r[0],r[1]))
            except psycopg.errors.InsufficientPrivilege: print('PASS',role,'trusted entry denied',flush=True)
            else: raise AssertionError(role+' trusted entry allowed')
        else:
            assert db.execute('select gate195.verified_finish212(%s,%s,%s)',(Jsonb(r[2]),r[0],r[1])).fetchone()[0]['action']=='ISSUED_TEST_BLID'
            print('PASS trusted verifier entry',flush=True)
    finally: db.execute('reset role')
