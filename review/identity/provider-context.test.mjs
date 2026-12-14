import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectProviderContext} from './provider-context.mjs';
const now=1000000;
const expected={accountId:'00000000-0000-4000-8000-000000000001',sessionId:'00000000-0000-4000-8000-000000000002',challengeId:'00000000-0000-4000-8000-000000000003',provider:'synthetic',audience:'test',purpose:'BLID_PERSON_VERIFICATION',expiresAt:now+60000};
const response={...expected,issuedAt:now-1000};
function check(e,r,n,matched){const v=inspectProviderContext(e,r,n);assert.equal(v.contextMatched,matched);assert.equal(v.issuanceAllowed,false);assert.equal(v.personVerified,false);assert.equal(v.blid,null);}
test('matching context still cannot issue',()=>check(expected,response,now,true));
for(const k of ['accountId','sessionId','challengeId','provider','audience','purpose'])test('reject mismatched '+k,()=>check(expected,{...response,[k]:'wrong'},now,false));
test('reject expired response',()=>check(expected,{...response,expiresAt:now},now,false));
test('reject future issuance',()=>check(expected,{...response,issuedAt:now+1},now,false));
test('reject excessive validity',()=>check(expected,{...response,issuedAt:now-300000},now,false));
test('reject expiry beyond challenge',()=>check(expected,{...response,expiresAt:expected.expiresAt+1},now,false));
test('reject expired challenge',()=>check({...expected,expiresAt:now},response,now,false));
test('reject missing response',()=>check(expected,null,now,false));
test('reject wrong shared purpose',()=>check({...expected,purpose:'OTHER'},{...response,purpose:'OTHER'},now,false));
