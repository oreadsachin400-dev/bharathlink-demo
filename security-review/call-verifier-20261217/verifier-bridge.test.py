import importlib.util
import tempfile,time
from pathlib import Path
from uuid import uuid4
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from signature import ISSUER
from durable_policy import DurablePolicy
spec=importlib.util.spec_from_file_location("bridge",Path(__file__).with_name("verifier-bridge.py"))
bridge=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
a,b=[ec.generate_private_key(ec.SECP256R1()) for _ in range(2)]
now=int(time.time())
claims=dict(iss=ISSUER,aud="authenticated",role="authenticated",is_anonymous=False,iat=now-5,exp=now+120,sub=str(uuid4()),session_id=str(uuid4()))
def token(key,kid,**patch):
    return jwt.encode(claims|patch,key,algorithm="ES256",headers={"kid":kid})
with tempfile.TemporaryDirectory() as d:
    p=DurablePolicy(Path(d)/"state.sqlite")
    try:
        p.install(1,{"a":a.public_key()})
        ta=token(a,"a")
        assert bridge.verify_for_calling(p,ta)==claims
        print("PASS signed JWT")
        for label,t in [("wrong signature",token(b,"a")),("unknown key",token(b,"b")),("wrong issuer",token(a,"a",iss="https://invalid.example")),("wrong audience",token(a,"a",aud="anon")),("expired",token(a,"a",exp=now-1)),("anonymous",token(a,"a",is_anonymous=True)),("malformed","invalid.jwt.token")]:
            assert bridge.verify_for_calling(p,t) is None,label
            print("PASS",label)
        p.install(2,{"b":b.public_key()})
        assert bridge.verify_for_calling(p,ta) is None
        print("PASS retired key")
        assert bridge.verify_for_calling(p,token(b,"b"))==claims
        print("PASS successor key")
        p.invalidate()
        assert bridge.verify_for_calling(p,token(b,"b")) is None
        print("PASS invalidated policy")
    finally:
        p.close()
print("11/11 PASS (synthetic signed JWTs, isolated durable policy)")
