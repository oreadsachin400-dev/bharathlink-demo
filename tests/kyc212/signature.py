"""Disposable verifier prototype. No hosted key discovery or deployment."""
import time,uuid
import jwt
ISSUER="https://fsdusofbpwdrdvgexxyw.supabase.co/auth/v1"
def verify(token,keys):
    if not isinstance(token,str) or len(token)>16384:
        raise ValueError("invalid token")
    header=jwt.get_unverified_header(token)
    kid=header.get("kid")
    if header.get("alg")!="ES256" or not isinstance(kid,str) or kid not in keys or any(k in header for k in ("jku","jwk","x5u","crit")):
        raise ValueError("invalid key policy")
    claims=jwt.decode(token,keys[kid],algorithms=["ES256"],issuer=ISSUER,audience="authenticated",options={"require":["iss","aud","exp","iat","sub","session_id","role","is_anonymous"],"strict_aud":True})
    if claims["role"]!="authenticated" or claims["is_anonymous"] is not False:
        raise ValueError("invalid role")
    for name in ("exp","iat"):
        if type(claims[name]) is not int:
            raise ValueError("invalid timestamp")
    if "nbf" in claims and type(claims["nbf"]) is not int:
        raise ValueError("invalid timestamp")
    for name in ("sub","session_id"):
        uuid.UUID(claims[name])
    if claims["exp"]<=time.time():
        raise ValueError("expired")
    return claims
