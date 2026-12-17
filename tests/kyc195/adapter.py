"""Synthetic TEST boundary only. The verifier receives a pinned public key, never a client trust flag."""
from datetime import datetime, timezone
from uuid import UUID
import json

def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def submit(db, pinned, record, signature):
    body = canonical(record)
    pinned.verify(signature, body)
    data = json.loads(body)
    if set(data) != {'provider','purpose','account','sid','challenge','evidence','outcome','subject','deadline'}:
        raise ValueError('schema')
    if data['provider'] != 'SYNTHETIC_TEST_ONLY' or data['purpose'] != 'BLID/TEST/195/registration':
        raise ValueError('context')
    if type(data['deadline']) is not int:
        raise ValueError('deadline')
    # Every caller-controlled value is a parameter. PostgreSQL checks the signed
    # binding, freshness and unique evidence ID independently of this process.
    db.execute('select gate195.attest(%s,%s,%s,%s,%s,%s,%s)', (
        *(UUID(data[k]) for k in ('account','sid','challenge','evidence')),
        data['outcome'], None if data['subject'] is None else UUID(data['subject']),
        datetime.fromtimestamp(data['deadline'], timezone.utc)))
