import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from key_checkpoint import Checkpoint
def deny(label,fn):
    try: fn()
    except ValueError: print('PASS',label)
    else: raise AssertionError(label)
a,b,c=[ec.generate_private_key(ec.SECP256R1()).public_key() for _ in range(3)]
with tempfile.TemporaryDirectory() as d:
    path=Path(d)/'checkpoint.sqlite'
    p=Checkpoint(path)
    p.advance(1,{'a':a})
    p.advance(2,{'a':a,'b':b})
    p.advance(3,{'b':b})
    p.close()
    p=Checkpoint(path)
    deny('restart stale version',lambda:p.advance(2,{'b':b}))
    deny('restart retired key',lambda:p.advance(4,{'a':a,'b':b}))
    deny('restart substituted key',lambda:p.advance(4,{'b':c}))
    assert p.db.execute('select version from state').fetchone()==(3,)
    print('PASS rejected updates preserve version')
    assert p.db.execute("select retired from keys where kid='a'").fetchone()==(1,)
    print('PASS retired history preserved')
    p.advance(4,{'b':b,'c':c})
    p.db.execute("begin immediate")
    p.db.execute("update state set version=99")
    p.db.execute("update keys set retired=0 where kid='a'")
    p.close()
    p=Checkpoint(path)
    assert p.db.execute('select version from state').fetchone()==(4,)
    print('PASS interrupted transaction version rollback')
    deny('interrupted transaction cannot revive key',lambda:p.advance(5,{'a':a,'b':b}))
    p.advance(5,{'c':c})
    p.close()
    p=Checkpoint(path)
    deny('second restart retired key',lambda:p.advance(6,{'b':b,'c':c}))
    p.advance(6,{'c':c})
    assert p.db.execute('select version from state').fetchone()==(6,)
    print('PASS valid successor after restart')
    p.close()
