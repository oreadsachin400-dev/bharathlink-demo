import time,uuid
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from signature import verify,ISSUER
key=ec.generate_private_key(ec.SECP256R1())
other=ec.generate_private_key(ec.SECP256R1())
keys={"test":key.public_key()}
now=int(time.time())
good=dict(iss=ISSUER,aud="authenticated",role="authenticated",is_anonymous=False,iat=now,exp=now+60,sub=str(uuid.uuid4()),session_id=str(uuid.uuid4()))
def sign(c=good,k=key,headers=None):
    return jwt.encode(c,k,algorithm="ES256",headers=headers or {"kid":"test"})
def deny(label,token):
    try: verify(token,keys)
    except (jwt.PyJWTError,ValueError,TypeError,AttributeError):
        print("PASS",label,flush=True)
        return
    raise AssertionError(label)
assert verify(sign(),keys)==good
print("PASS valid signed token",flush=True)
deny("foreign signing key",sign(k=other))
deny("unknown key id",sign(headers={"kid":"other"}))
deny("remote key header",sign(headers={"kid":"test","jku":"https://invalid.example"}))
parts=sign().split(".")
parts[2]=("A" if parts[2][0]!="A" else "B")+parts[2][1:]
deny("modified signature",".".join(parts))
deny("modified payload",parts[0]+"."+sign(dict(good,sub=str(uuid.uuid4()))).split(".")[1]+"."+sign().split(".")[2])
deny("unsigned token",jwt.encode(good,key="",algorithm="none",headers={"kid":"test"}))
deny("symmetric algorithm",jwt.encode(good,key="x"*32,algorithm="HS256",headers={"kid":"test"}))
for name,value in [("iss","https://other.invalid/auth/v1"),("aud","anon"),("role","service_role"),("is_anonymous",True),("exp",now-1),("iat",now+60),("nbf",now+60),("exp",str(now+60)),("sub","invalid"),("session_id","invalid")]:
    deny("invalid "+name+" "+str(value),sign(dict(good,**{name:value})))
for name in good:
    deny("missing "+name,sign({k:v for k,v in good.items() if k!=name}))
