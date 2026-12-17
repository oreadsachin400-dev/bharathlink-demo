import time
from unittest.mock import patch
from uuid import uuid4
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from signature import ISSUER
from key_policy import KeyPolicy
a,b=[ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
now=int(time.time())
claims=dict(iss=ISSUER,aud='authenticated',role='authenticated',is_anonymous=False,iat=now,exp=now+120,sub=str(uuid4()),session_id=str(uuid4()))
def token(k,kid): return jwt.encode(claims,k,algorithm='ES256',headers={'kid':kid})
ta,tb=token(a,'a'),token(b,'b')
p=KeyPolicy()
def deny(label,fn):
    try: fn()
    except (ValueError,jwt.PyJWTError): print('PASS',label)
    else: raise AssertionError(label)
deny('uninitialized policy',lambda:p.verify(ta))
p.install(1,{'a':a.public_key()})
assert p.verify(ta)==claims
print('PASS initial key')
deny('unknown new key',lambda:p.verify(tb))
p.install(2,{'a':a.public_key(),'b':b.public_key()})
assert p.verify(ta)==claims and p.verify(tb)==claims
print('PASS overlapping rotation')
p.install(3,{'b':b.public_key()})
deny('retired key',lambda:p.verify(ta))
deny('stale snapshot',lambda:p.install(2,{'b':b.public_key()}))
deny('retired identifier resurrection',lambda:p.install(4,{'a':a.public_key()}))
deny('same identifier substitution',lambda:p.install(4,{'b':a.public_key()}))
deny('empty snapshot',lambda:p.install(4,{}))
deny('wrong curve',lambda:p.install(4,{'c':ec.generate_private_key(ec.SECP384R1()).public_key()}))
deny('excessive TTL',lambda:p.install(4,{'b':b.public_key()},31))
with patch('key_policy.time.monotonic',return_value=p._deadline):
    deny('expired snapshot',lambda:p.verify(tb))
p.invalidate()
deny('emergency invalidation',lambda:p.verify(tb))
p.install(4,{'b':b.public_key()})
assert p.verify(tb)==claims
print('PASS fresh trusted snapshot restores availability')
