import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {prepareLedgerReview} from './ledger-adapter.mjs';
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const key=publicKey.export({type:'spki',format:'pem'});
const now=1000000;
const id=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const expected={accountId:id(1),sessionId:id(2),challengeId:id(3),provider:'SYNTHETIC_TEST_ONLY',audience:'test',purpose:'BLID_PERSON_VERIFICATION',expiresAt:now+60000};
const base={...expected,issuedAt:now-1000,evidenceId:id(4),outcome:'NO_MATCH'};
function run(response,context=expected,tamper=false){const payload=Buffer.from(JSON.stringify(response));const sig=sign(null,tamper?Buffer.from('other'):payload,privateKey).toString('base64url');return prepareLedgerReview(context,payload,sig,key,now);}
function closed(r){assert.equal(r.writeAllowed,false);assert.equal(r.blid,null);}
for(const outcome of ['EXACT_MATCH','POSSIBLE_MATCH','UNKNOWN','UNAVAILABLE'])test('maps '+outcome+' without writes',()=>{const r=run({...base,outcome});closed(r);assert.deepEqual(r.reviewArguments,[id(1),id(2),id(3),id(4),outcome]);});
test('NO_MATCH cannot issue',()=>{const r=run(base);closed(r);assert.equal(r.reason,'ISSUANCE_DISABLED');assert.equal(r.reviewArguments,undefined);});
test('unreleased provider',()=>{const ctx={...expected,provider:'other'};const r=run({...base,...ctx},ctx);closed(r);assert.equal(r.reason,'PROVIDER_NOT_RELEASED');});
test('wrong session',()=>{const r=run({...base,sessionId:id(9)});closed(r);assert.equal(r.action,'REJECTED');assert.equal(r.reviewArguments,undefined);});
test('invalid signature',()=>{const r=run(base,expected,true);closed(r);assert.equal(r.action,'REJECTED');assert.equal(r.reviewArguments,undefined);});
test('oversized payload',()=>{const r=prepareLedgerReview(expected,Buffer.alloc(16385),'',key,now);closed(r);assert.equal(r.reason,'INVALID_PAYLOAD');});
test('non-buffer payload',()=>{const r=prepareLedgerReview(expected,'{}','',key,now);closed(r);assert.equal(r.reason,'INVALID_PAYLOAD');});
