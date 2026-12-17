import sys,time,secrets
from pathlib import Path
from uuid import uuid4
import psycopg,jwt
from cryptography.hazmat.primitives.asymmetric import ec
from restricted_gateway import finish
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
    db.execute('set role verifier212')
    try: return finish(db,token,r[0],r[1],keys)
    finally: db.execute('reset role')
def deny(label,r,claims=None,k=key):
    try: call(r,claims,k)
    except (ValueError,jwt.PyJWTError,psycopg.errors.RaiseException):
        print('PASS',label,flush=True)
        return
    raise AssertionError(label)
db.execute(Path(__file__).with_name('roles.sql').read_text())
r=seed()
deny('foreign signature denied',r,k=ec.generate_private_key(ec.SECP256R1()))
deny('signed wrong account denied',r,dict(r[2],sub=str(uuid4())))
deny('signed wrong session denied',r,dict(r[2],session_id=str(uuid4())))
deny('signed expired token denied',r,dict(r[2],exp=int(time.time())-1))
assert call(r)['action']=='ISSUED_TEST_BLID'
print('PASS signed bound issuance',flush=True)
deny('signed challenge replay denied',r)
s=seed(r[3])
result=call(s)
assert result['action']=='SECURE_RECOVERY_REQUIRED' and 'blid' not in result
print('PASS duplicate person routes to recovery without BLID disclosure',flush=True)
s=seed()
db.execute('update auth212.refresh_tokens set revoked=true where sid=%s',(s[2]['session_id'],))
deny('signed revoked session denied',s)
assert not db.execute('select exists(select from blid_core_v1_test.account_links where account_id=%s)',(s[2]['sub'],)).fetchone()[0]
print('PASS denied session creates no account link',flush=True)
