"""Isolated key lifecycle policy; trusted snapshot source not implemented."""
import threading,time
from cryptography.hazmat.primitives.asymmetric import ec
from signature import verify
class KeyPolicy:
    def __init__(self):
        self._lock=threading.RLock()
        self._version=-1
        self._keys={}
        self._deadline=0
        self._retired=set()
    def install(self,version,keys,ttl=30):
        with self._lock:
            if type(version) is not int or version<=self._version:
                raise ValueError("stale snapshot")
            if type(ttl) is not int or not 1<=ttl<=30 or not keys:
                raise ValueError("invalid snapshot")
            if any(not isinstance(k,str) or not k or k in self._retired or not isinstance(v,ec.EllipticCurvePublicKey) or not isinstance(v.curve,ec.SECP256R1) for k,v in keys.items()):
                raise ValueError("invalid signing key")
            for k in self._keys.keys() & keys.keys():
                if self._keys[k].public_numbers()!=keys[k].public_numbers():
                    raise ValueError("key identifier reused")
            self._retired.update(self._keys.keys()-keys.keys())
            self._keys=dict(keys)
            self._version=version
            self._deadline=time.monotonic()+ttl
    def verify(self,token):
        with self._lock:
            if time.monotonic()>=self._deadline:
                raise ValueError("key snapshot expired")
            claims=verify(token,self._keys)
            if time.monotonic()>=self._deadline:
                raise ValueError("key snapshot expired")
            return claims
    def invalidate(self):
        with self._lock:
            self._deadline=0
