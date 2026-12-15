// Disposable service boundary. The caller supplies an authenticated transport bearer.
// Pending proof material never crosses the server boundary in plaintext.
import {assertPublicP256,derivedProofKey,p256Fingerprint,utf8,b64url,rawSignature,sha256b64} from './continuity.mjs'
const {subtle}=crypto
export const algorithm={name:'ECDSA',hash:'SHA-256'}
export function transcript(c){
  return JSON.stringify(['BHARATHLINK_P0B_LAB_V1',c.uid,c.sid,c.did,c.nonce,c.expires,
    c.digest,c.requestHash,c.encPin,c.signPin,c.ephemeral])
}
export function signed(context,secret){
  return utf8.encode(JSON.stringify([context,b64url(secret)]))
}
const requestHash=req=>sha256b64(JSON.stringify(req))
export function verifier(db){
  const pending=new Map()
  async function issue(bearer,request){
    const req=structuredClone(request)
    const {rows:[{c}]}=await db.query('select rpc.issue($1,$2) c',[bearer,req])
    for(const [id,item] of pending)if(Date.parse(item.challenge.expires)<=Date.now())pending.delete(id)
    const kp=await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},false,['deriveBits'])
    const challenge={...c,ephemeral:assertPublicP256(await subtle.exportKey('jwk',kp.publicKey)),
      requestHash:await requestHash(req),encPin:await p256Fingerprint(c.enc),signPin:await p256Fingerprint(c.signer)}
    const context=transcript(challenge)
    const key=await derivedProofKey(kp.privateKey,c.enc,context)
    const secret=crypto.getRandomValues(new Uint8Array(32))
    const iv=crypto.getRandomValues(new Uint8Array(12))
    const cipher=await subtle.encrypt({name:'AES-GCM',iv,additionalData:utf8.encode(context)},key,secret)
    pending.set(c.nonce,{challenge,context,secret,bearerHash:await sha256b64(bearer),req})
    return structuredClone({...challenge,iv,cipher})
  }
  async function finish(bearer,nonce,signature){
    const item=pending.get(nonce)
    pending.delete(nonce)
    if(!item)throw Error('unknown proof')
    const {challenge:c,context,secret,bearerHash,req}=item
    try{
      if(Date.parse(c.expires)<=Date.now()||bearerHash!==await sha256b64(bearer))throw Error('invalid proof')
      const pub=await subtle.importKey('jwk',assertPublicP256(c.signer),{name:'ECDSA',namedCurve:'P-256'},false,['verify'])
      if(!await subtle.verify(algorithm,pub,rawSignature(signature),signed(context,secret)))throw Error('invalid proof')
      if(req.op==='send'){
        for(const e of req.wire.p_envelopes)
          await subtle.importKey('jwk',assertPublicP256(e.eph_pub),{name:'ECDH',namedCurve:'P-256'},false,[])
      }
      const {rows:[{result}]}=await db.query('select rpc.finish($1,$2,$3) result',[bearer,nonce,req])
      return result
    }finally{secret.fill(0)}
  }
  return {issue,finish}
}
