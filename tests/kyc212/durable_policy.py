"""Single-process isolated prototype; snapshot authority is external."""
import threading
from key_policy import KeyPolicy
from key_checkpoint import Checkpoint
class DurablePolicy:
    def __init__(self,path):
        self._lock=threading.RLock()
        self._checkpoint=Checkpoint(path)
        self._policy=KeyPolicy()
    def install(self,version,keys,ttl=30):
        with self._lock:
            self._policy.invalidate()
            candidate=KeyPolicy()
            candidate.install(version,keys,ttl)
            self._checkpoint.advance(version,keys)
            self._policy=candidate
    def verify(self,token):
        with self._lock:
            return self._policy.verify(token)
    def invalidate(self):
        with self._lock:
            self._policy.invalidate()
    def close(self):
        with self._lock:
            self._policy.invalidate()
            self._checkpoint.close()
