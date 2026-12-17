import assert from 'node:assert/strict';
import {createHash,webcrypto} from 'node:crypto';
import {callingFingerprint as fp} from './fingerprint.mjs';
const s=webcrypto.subtle;
const gen=async()=>s.exportKey('jwk',(await s.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])).publicKey);
const k=await gen();
const expected=createHash('sha256').update(JSON.stringify({crv:'P-256',kty:'EC',x:k.x,y:k.y})).digest('base64url');
const cases=[
['SQL canonical format',async()=>assert.equal(await fp(k,s),expected)],
['field order',async()=>assert.equal(await fp({y:k.y,x:k.x,kty:k.kty,crv:k.crv},s),expected)],
['private field',()=>assert.rejects(fp({...k,d:'secret'},s))],
['wrong curve',()=>assert.rejects(fp({...k,crv:'P-384'},s))],
['wrong type',()=>assert.rejects(fp({...k,kty:'RSA'},s))],
['coordinate length',()=>assert.rejects(fp({...k,x:'a'},s))],
['invalid point',()=>assert.rejects(fp({...k,x:'A'.repeat(43),y:'A'.repeat(43)},s))],
['empty key',()=>assert.rejects(fp(null,s))],
['distinct keys',async()=>assert.notEqual(await fp(await gen(),s),expected)]
];
for(const [name,run] of cases){await run();console.log('PASS '+name);}
console.log('9/9 PASS');
