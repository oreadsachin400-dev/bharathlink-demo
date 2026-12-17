import tempfile,time
from pathlib import Path
from uuid import uuid4
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from signature import ISSUER
from durable_policy import DurablePolicy
a,b=[ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
now=int(time.time())
claims=dict(iss=ISSUER,aud='authenticated',role='authenticated',is_anonymous=False,iat=now,exp=now+120,sub=str(uuid4()),session_id=str(uuid4()))
def token(k,kid): return jwt.encode(claims,k,algorithm='ES256',headers={'kid':kid})
ta,tb=token(a,'a'),token(b,'b')
def deny(label,fn):
    try: fn()
    except (ValueError,jwt.PyJWTError): print('PASS',label)
    else: raise AssertionError(label)
with tempfile.TemporaryDirectory() as d:
    path=Path(d)/'state.sqlite'
    p=DurablePolicy(path)
    p.install(1,{'a':a.public_key()})
    assert p.verify(ta)==claims
    print('PASS initial trusted snapshot')
    p.install(2,{'b':b.public_key()})
    deny('retired signature',lambda:p.verify(ta))
    p.close()
    p=DurablePolicy(path)
    deny('restart starts closed',lambda:p.verify(tb))
    deny('restart stale snapshot',lambda:p.install(2,{'b':b.public_key()}))
    deny('restart retired key snapshot',lambda:p.install(3,{'a':a.public_key()}))
    p.install(3,{'b':b.public_key()})
    assert p.verify(tb)==claims
    print('PASS fresh successor restores service')
    deny('substituted key snapshot',lambda:p.install(4,{'b':a.public_key()}))
    deny('failed install closes prior policy',lambda:p.verify(tb))
    p.install(4,{'b':b.public_key()})
    assert p.verify(tb)==claims
    print('PASS recovery after rejected update')
    p.close()
