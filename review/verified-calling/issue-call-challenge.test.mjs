import test from 'node:test';
import assert from 'node:assert/strict';
import {issueCallChallenge} from './issue-call-challenge.mjs';
const now=1000;
const active={status:'VERIFIED',revoked:false,expiresAt:90000};
const fixture=()=>({releaseState:'PRODUCTION_APPROVED',session:{id:'s',active:true,userId:'u',expiresAt:90000},call:{id:'c',eligible:true,callerId:'u',recipientId:'v',expiresAt:50000},authority:{...active,id:'a',userId:'u',organizationId:'o',endpointId:'e'},organization:{...active,id:'o'},endpoint:{...active,id:'e',organizationId:'o'},device:{...active,id:'d',userId:'u',canonicalTrustVerified:true},membership:{active:true,userId:'u',organizationId:'o'}});
async function run(r,nonce='n'){let writes=0;const result=await issueCallChallenge({sessionId:'s',callId:'c',authorityId:'a',deviceId:'d',transaction:fn=>fn({loadLockedChallengeContext:async()=>r,currentTimeMs:async()=>now,insertUniqueChallenge:async()=>{writes++;return nonce?{nonce}:null}})});return {result,writes};}
test('approved fixture and bounded expiry',async()=>{const x=await run(fixture());assert.equal(x.result.allowed,true);assert.equal(x.result.expiresAt,50000);assert.equal(x.writes,1);});
for(const [name,mutate] of Object.entries({hold:r=>r.releaseState='SECURITY_HOLD',wrongSession:r=>r.session.id='other',expiredSession:r=>r.session.expiresAt=now,wrongCaller:r=>r.call.callerId='other',expiredCall:r=>r.call.expiresAt=now,revokedAuthority:r=>r.authority.revoked=true,suspendedOrg:r=>r.organization.status='SUSPENDED',wrongEndpoint:r=>r.endpoint.organizationId='other',untrustedDevice:r=>r.device.canonicalTrustVerified=false,revokedDevice:r=>r.device.revoked=true,wrongDeviceOwner:r=>r.device.userId='other',inactiveMembership:r=>r.membership.active=false})){test(name,async()=>{const r=fixture();mutate(r);const x=await run(r);assert.equal(x.result.allowed,false);assert.equal(x.writes,0);});}
test('duplicate insertion denied',async()=>{assert.equal((await run(fixture(),null)).result.allowed,false);});
test('transaction failure denied',async()=>{assert.equal((await issueCallChallenge({transaction:async()=>{throw Error('fixture')}})).allowed,false);});
