"""CI-only synthetic verifier fixture; never deploy or use real credentials."""
import importlib.util,json,sys,tempfile,time
from pathlib import Path
from uuid import uuid4
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from signature import ISSUER
from durable_policy import DurablePolicy
spec=importlib.util.spec_from_file_location("bridge",Path(__file__).with_name("verifier-bridge.py"))
bridge=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
key=ec.generate_private_key(ec.SECP256R1())
now=int(time.time())
claims=dict(iss=ISSUER,aud="authenticated",role="authenticated",is_anonymous=False,iat=now-5,exp=now+120,sub=str(uuid4()),session_id=str(uuid4()))
with tempfile.TemporaryDirectory() as d:
    p=DurablePolicy(Path(d)/"state.sqlite")
    try:
        p.install(1,{"fixture":key.public_key()},ttl=30)
        token=jwt.encode(claims,key,algorithm="ES256",headers={"kid":"fixture"})
        print(json.dumps({"token":token,"account":claims["sub"],"session":claims["session_id"]}),flush=True)
        for line in sys.stdin:
            if len(line)>20000:
                print("null",flush=True)
                continue
            try:
                request=json.loads(line)
                result=bridge.verify_for_calling(p,request["bearer"])
            except Exception:
                result=None
            print(json.dumps(result),flush=True)
    finally:
        p.close()
