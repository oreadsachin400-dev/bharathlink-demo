import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {transcript,verifyCallSignature} from './call-signature.mjs';
test('call proof binds all identities and rejects invalid or expired evidence',()=>{
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const trustedPublicJwk=publicKey.export({format:'jwk'});
 const expectedContext=Object.fromEntries(['callId','callerId','recipientId','organizationId','endpointId','authorityId','deviceId','nonce'].map(k=>[k,randomUUID()]));
 Object.assign(expectedContext,{issuedAt:1000,expiresAt:61000});
 const signature=sign('sha256',transcript(expectedContext),{key:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const input={expectedContext,trustedPublicJwk,signature};
 assert.equal(verifyCallSignature(input,2000),true);
 for(const k of Object.keys(expectedContext).filter(k=>k.endsWith('Id')||k==='nonce')) assert.equal(verifyCallSignature({...input,expectedContext:{...expectedContext,[k]:randomUUID()}},2000),false,k);
 for(const now of [999,61000,NaN]) assert.equal(verifyCallSignature(input,now),false);
 assert.equal(verifyCallSignature({...input,signature:'bad'},2000),false);
 assert.equal(verifyCallSignature({...input,trustedPublicJwk:generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'jwk'})},2000),false);
 assert.equal(verifyCallSignature({...input,expectedContext:{...expectedContext,expiresAt:61001}},2000),false);
});
