import assert from 'node:assert/strict';
import {webcrypto,randomUUID,randomBytes} from 'node:crypto';
import {callingFingerprint} from './fingerprint.mjs';
import {transcript,verifyCallingProof} from './signature.mjs';
const s=webcrypto.subtle;
const gen=()=>s.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
const pair=await gen(), other=await gen();
const jwk=await s.exportKey('jwk',pair.publicKey);
const c={account:randomUUID(),session:randomUUID(),device:randomUUID(),blid:randomUUID(),approval:randomUUID(),nonce:randomBytes(32).toString('base64url'),fingerprint:await callingFingerprint(jwk,s)};
const sign=async(key,msg)=>new Uint8Array(await s.sign({name:'ECDSA',hash:'SHA-256'},key,msg));
const sig=await sign(pair.privateKey,transcript(c));
const verify=(ctx=c,key=jwk,proof=sig)=>verifyCallingProof(ctx,key,proof,s);
assert.equal(await verify(),true); console.log('PASS valid proof');
for(const field of ['account','session','device','blid','approval']){
 assert.equal(await verify({...c,[field]:randomUUID()}),false);console.log('PASS changed '+field);
}
assert.equal(await verify({...c,nonce:randomBytes(32).toString('base64url')}),false);console.log('PASS changed nonce');
assert.equal(await verify({...c,fingerprint:randomBytes(32).toString('base64url')}),false);console.log('PASS changed fingerprint');
assert.equal(await verify(c,jwk,await sign(other.privateKey,transcript(c))),false);console.log('PASS wrong signing key');
assert.equal(await verify(c,await s.exportKey('jwk',other.publicKey)),false);console.log('PASS substituted public key');
const tampered=sig.slice();tampered[0]^=1;
assert.equal(await verify(c,jwk,tampered),false);console.log('PASS tampered signature');
assert.equal(await verify(c,jwk,sig.slice(1)),false);console.log('PASS truncated signature');
await assert.rejects(verify({...c,session:'invalid'}));console.log('PASS malformed context');
assert.equal(await verify(c,jwk,await sign(pair.privateKey,new TextEncoder().encode('OTHER_DOMAIN'))),false);console.log('PASS wrong domain');
console.log('14/14 PASS');
