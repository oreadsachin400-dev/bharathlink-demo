"""Offline negatives only. No TEST credential, approval or database write."""
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from evidence_bridge import EvidenceBridge, DurablePolicy

a, op, s, c = [uuid4() for _ in range(4)]
policy = Mock(spec=DurablePolicy)
policy.verify.return_value = dict(sub=str(a),session_id=str(s))
pin = Ed25519PublicKey.from_public_bytes(bytes.fromhex(
    'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'))
db = Mock(autocommit=True,info=SimpleNamespace(transaction_status=0))
db.transaction.side_effect = nullcontext
# Deliberately incomplete, unsigned input. No valid approval can be created.
base = dict(account=str(a),sid=str(s),challenge=str(c),evidence=str(uuid4()))
def reject(name, principal=op, key=pin, role='attestor195', error=PermissionError, **fields):
    db.reset_mock()
    db.execute.return_value.fetchone.return_value = (role,role)
    gate = EvidenceBridge(policy,a,lambda:nullcontext((principal,key)))
    try:
        gate.stage(db,'invalid-fixture',c,{**base,**fields},bytes(64))
    except error:
        assert all(call.args == ('select session_user,current_user',) for call in db.execute.call_args_list)
        print('PASS',name)
        return
    raise AssertionError(name)
reject('self approval',principal=a)
reject('missing pin',key=None)
reject('foreign account',account=str(uuid4()))
reject('other session',sid=str(uuid4()))
reject('wrong challenge',challenge=str(uuid4()))
reject('account as subject',outcome='NO_MATCH',subject=str(a),error=ValueError)
reject('owner connection',role='postgres')
reject('invalid signature',error=InvalidSignature)
policy.verify.side_effect=ValueError('expired')
reject('expired authority',error=ValueError)
