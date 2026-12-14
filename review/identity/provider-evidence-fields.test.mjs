import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {inspectEvidenceFields} from './provider-evidence-fields.mjs';
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const key=publicKey.export({type:'spki',format:'pem'});
const now=1000000;
const id=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0');
const expected={accountId:id(1),sessionId:id(2),challengeId:id(3),provider:'synthetic',audience:'test',purpose:'BLID_PERSON_VERIFICATION',expiresAt:now+60000};
const base={...expected,issuedAt:now-1000,evidenceId:id(4),outcome:'NO_MATCH'};
function run(response,matched){const payload=Buffer.from(JSON.stringify(response));const result=inspectEvidenceFields(expected,payload,sign(null,payload,privateKey).toString('base64url'),key,now);assert.equal(result.matched,matched);assert.equal(result.issuanceAllowed,false);assert.equal(result.personVerified,false);assert.equal(result.blid,null);if(matched){assert.equal(result.evidenceId,response.evidenceId);assert.equal(result.outcome,response.outcome);}}
for(const outcome of ['NO_MATCH','EXACT_MATCH','POSSIBLE_MATCH','UNKNOWN','UNAVAILABLE'])test('signed '+outcome+' never issues',()=>run({...base,outcome},true));
test('missing evidence ID',()=>run({...base,evidenceId:undefined},false));
test('invalid evidence ID',()=>run({...base,evidenceId:'invalid'},false));
test('unknown outcome',()=>run({...base,outcome:'APPROVED'},false));
test('missing outcome',()=>run({...base,outcome:undefined},false));
test('wrong account',()=>run({...base,accountId:id(5)},false));
