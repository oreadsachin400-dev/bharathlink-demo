import pg from 'pg'
import vm from 'node:vm'
import assert from 'node:assert/strict'
import {readFileSync,statSync} from 'node:fs'
import {setTimeout as sleep} from 'node:timers/promises'
import {verifier,transcript,signed,algorithm} from './verifier.mjs'
import {utf8,derivedProofKey,b64url,sha256b64,p256Fingerprint} from './continuity.mjs'
const host=process.argv[2]
assert.match(host,/^\/tmp\/bl-lab\.[a-zA-Z0-9]{8}$/)
assert.equal(statSync(host).mode&0o777,0o700)
const connections=[]
async function connect(user){
  const c=new pg.Client({host,user,port:5432,database:'postgres',statement_timeout:6000})
  await c.connect()
  connections.push(c)
  return c
}
let count=0
const pass=(label,test)=>{assert.ok(test,label);console.log(++count,label)}
async function deny(label,task,expected){
  await assert.rejects(async()=>task(),e=>expected instanceof RegExp?expected.test(e.message):e.code===expected,label)
  pass(label,true)
}
const uuid=()=>crypto.randomUUID(),{subtle}=crypto
const sql=async(c,q,p=[])=>(await c.query(q,p)).rows
const one=async(c,q,p)=>Object.values((await sql(c,q,p))[0])[0]
const file=p=>readFileSync(new URL(p,import.meta.url),'utf8')
const app=file('../../../index.html')
const source=app.slice(app.indexOf('const E2EEBackend = '),app.indexOf('})(null);',app.indexOf('const E2EEBackend = '))+9)
const admin=await connect('fixture_admin')
const seed=(q,p)=>sql(admin,q,p)
try{
console.log(await one(admin,'show server_version'))
await admin.query(file('lab.sql'))
const client=await connect('lab_client'),v1=await connect('lab_verifier'),v2=await connect('lab_verifier')
const api=verifier(v1),other=verifier(v2)
pass('separate verifier connections',v1.processID!==v2.processID)
for(const db of [client,v1]){
  pass(db.user+' restricted',await one(db,`select not (rolsuper or rolcreaterole or rolcreatedb or rolbypassrls or
    pg_has_role(current_user,'lab_owner','MEMBER') or has_database_privilege(current_database(),'TEMP')) from pg_roles where rolname=current_user`))
  for(const q of ['select * from vault.devices','select * from vault.messages','update vault.accounts set held=false',
    'insert into vault.devices default values','set role lab_owner','create table public.x(i int)'])
    await deny(db.user+' '+q,()=>db.query(q),'42501')
}
for(const q of ["select rpc.issue('x','{}')","select rpc.finish('x',gen_random_uuid(),'{}')","set role lab_verifier"])
  await deny('client '+q,()=>client.query(q),'42501')
pass('all nine tables force RLS',await one(admin,`select count(*)=9 and bool_and(relrowsecurity and relforcerowsecurity)
 from pg_class where relnamespace='vault'::regnamespace and relkind='r'`))
pass('only pinned non-login definer RPCs',await one(admin,`select count(*)=2 and bool_and(prosecdef and not rolcanlogin and
  proconfig=array['search_path=""'] and not has_function_privilege('lab_client',p.oid,'execute')
  and has_function_privilege('lab_verifier',p.oid,'execute')) from pg_proc p join pg_roles on proowner=pg_roles.oid where pronamespace='rpc'::regnamespace`))
async function device(uid=uuid(),state='root'){
  const did=uuid(),sid=uuid(),token=b64url(crypto.getRandomValues(new Uint8Array(32)))
  const pair=await subtle.generateKey({name:'ECDH',namedCurve:'P-256'},false,['deriveBits'])
  const signing=await subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
  const enc=await subtle.exportKey('jwk',pair.publicKey),signer=await subtle.exportKey('jwk',signing.publicKey)
  await seed('insert into vault.accounts values($1,false) on conflict do nothing',[uid])
  await seed('insert into vault.devices(did,uid,enc,signer,state) values($1,$2,$3,$4,$5)',[did,uid,enc,signer,state])
  await seed("insert into vault.sessions values($1,sha256(convert_to($2,'UTF8')),$3,$4,clock_timestamp()+interval '1 hour',true)",[sid,token,uid,did])
  return {uid,did,sid,token,enc,signer,privateKey:pair.privateKey,sign:signing.privateKey}
}
const a=await device(),b=await device(),c=await device(),linked=await device(a.uid,'pending'),legacy=await device(a.uid,'legacy')
// Isolate policy behavior from ACL denials. Roll back the temporary lab-only grants.
await admin.query('begin; grant usage on schema vault to lab_client; grant select on vault.devices to lab_client; set local role lab_client')
pass('RLS active for client even with SELECT',await one(admin,"select row_security_active('vault.devices')"))
pass('populated table invisible through RLS',await one(admin,'select count(*)=0 from vault.devices'))
await admin.query('rollback')
const insertKey=(enc,signer)=>seed("insert into vault.devices(did,uid,enc,signer,state) values(gen_random_uuid(),$1,$2,$3,'pending')",[a.uid,enc,signer])
const extra=await subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
const freshPub=await subtle.exportKey('jwk',extra.publicKey)
await deny('duplicate public point with new metadata',()=>insertKey({...a.enc,kid:'other'},freshPub),'23505')
await deny('signing point as encryption key',()=>insertKey(a.signer,freshPub),/key role mismatch/)
await deny('reject private JWK field',()=>insertKey({...a.enc,d:'synthetic'},freshPub),'23514')
pass('signer nonexportable',!a.sign.extractable&&!a.privateKey.extractable)
const alt=uuid()
await seed("insert into vault.sessions values(gen_random_uuid(),sha256(convert_to($1,'UTF8')),$2,$3,now()+interval '1 hour',true)",[alt,a.uid,a.did])
const cid=uuid(),roster={op:'roster',cid}
const add=x=>seed('insert into vault.members(cid,uid) values($1,$2)',[cid,x.uid])
await add(a);await add(b)
async function prove(x,ch,req){
  assert.equal(ch.uid,x.uid);assert.equal(ch.did,x.did);assert.equal(ch.sid,x.sid)
  assert.equal(ch.requestHash,await sha256b64(JSON.stringify(req)))
  assert.equal(ch.encPin,await p256Fingerprint(x.enc));assert.equal(ch.signPin,await p256Fingerprint(x.signer))
  const context=transcript(ch)
  const key=await derivedProofKey(x.privateKey,ch.ephemeral,context)
  const secret=await subtle.decrypt({name:'AES-GCM',iv:ch.iv,additionalData:utf8.encode(context)},key,ch.cipher)
  return b64url(await subtle.sign(algorithm,x.sign,signed(context,secret)))
}
async function prep(x,req,service=api){
  const challenge=await service.issue(x.token,req)
  const sig=await prove(x,challenge,req)
  return {challenge,sig,run:()=>service.finish(x.token,challenge.nonce,sig)}
}
async function call(x,req){return (await prep(x,req)).run()}
const target=(x,op='approve')=>({op,target:x.did,signer:x.signer,enc:x.enc})
await deny('unknown bearer',()=>api.issue('none',roster),/denied/)
await deny('pending cannot self-authorize',()=>call(linked,target(linked)),/denied/)
await deny('legacy remains held',()=>call(a,target(legacy)),/target/)
await deny('other account cannot approve',()=>call(b,target(linked)),/target/)
await deny('substituted approval key',()=>call(a,{...target(linked),enc:b.enc}),/target/)
await deny('nonmember directory',()=>call(c,roster),/membership/)
const bad=await api.issue(a.token,roster)
await deny('wrong ECDH key',()=>prove({...a,privateKey:b.privateKey},bad,roster),/operation|decrypt/i)
await deny('wrong signing key',async()=>api.finish(a.token,bad.nonce,await prove({...a,sign:b.sign},bad,roster)),/invalid proof/)
const same=await prep(a,roster)
await deny('same device different session at verifier',()=>api.finish(alt,same.challenge.nonce,same.sig),/invalid proof/)
await deny('same device different session at database',()=>v2.query('select rpc.finish($1,$2,$3)',[alt,same.challenge.nonce,roster]),/challenge/)
const swapped=await prep(a,roster)
await deny('other session proof',()=>api.finish(b.token,swapped.challenge.nonce,swapped.sig),/invalid proof/)
const first=await prep(a,roster),second=await prep(a,roster)
await deny('other nonce signature',()=>api.finish(a.token,second.challenge.nonce,first.sig),/invalid proof/)
pass('valid dual proof',(await first.run()).devices.length===2)
await deny('memory replay',first.run,/unknown proof/)
const spend=(db,ch,request)=>db.query('select rpc.finish($1,$2,$3)',[a.token,ch.nonce,request])
await deny('durable challenge replay on other connection',()=>spend(v2,first.challenge,roster),/challenge/)
const stale=await prep(a,roster)
await deny('request substitution',()=>spend(v2,stale.challenge,target(linked)),/challenge/)
await seed("update vault.challenges set deadline=now()-interval '1 second' where nonce=$1",[stale.challenge.nonce])
await deny('expired DB challenge',stale.run,/challenge/)
pass('signed approval of synthetic pending device',await call(a,target(linked)))
pass('newly approved device proves both keys',(await call(linked,roster)).devices.length===3)
for(const [label,mutate,restore] of [
 ['held account','update vault.accounts set held=true','update vault.accounts set held=false'],
 ['ended session','update vault.sessions set active=false','update vault.sessions set active=true'],
 ['expired session','update vault.sessions set expires=now()', "update vault.sessions set expires=now()+interval '1 hour'"]]){
  const staged=await prep(a,roster)
  await seed(mutate+' where uid=$1',[a.uid])
  await deny(label,staged.run,/denied/)
  await seed(restore+' where uid=$1',[a.uid])
}
// Adapt only the extracted P0-A transport in the VM. No browser release.
let capture,onlyCapture=false,blob,readId
function transport(x){
  const read=async q=>[await call(x,{op:'read',cid:q.p_conversation_id,mid:readId})]
  const gateway={async open(token,uid,did,pub){
    assert.equal(token,x.token);assert.equal(uid,x.uid);assert.equal(did,x.did)
    assert.equal(await p256Fingerprint(pub),await p256Fingerprint(x.enc))
    const check=async()=>{await call(x,roster)}
    return {check,async roster(room){
      const r=await call(x,{op:'roster',cid:room})
      return {...r,manifest:structuredClone(r.devices)}
    },async send(version,op,wire){
      assert.equal(op,'send_encrypted_message_v2')
      capture={op:'send',cid,wire:structuredClone(wire),version,...(blob?{blob}:{})}
      return onlyCapture?null:call(x,capture)
    },read,async verifyPage(q,page){assert.deepEqual(await read(q),page)}}
  }}
  const t=vm.runInNewContext(source.replace('})(null);','})(gateway);')+'\nE2EEBackend',
    {crypto,gateway,performance,TextEncoder,TextDecoder,structuredClone,atob,btoa,
    Supabase:{accessToken:x.token,authEpoch:1,currentAuthUser:async()=>({id:x.uid})},
    LocationShare:{sanitize:()=>null},ContactShare:{sanitize:()=>null}})
  t.getLocal=async()=>({userId:x.uid,deviceId:x.did,privateKey:x.privateKey,publicJwk:x.enc})
  t.bindUploadedEncryptedMedia=async()=>{}
  return t
}
const sender=transport(a),reader=transport(b)
const key=await subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt'])
const iv=crypto.getRandomValues(new Uint8Array(12)),bytes=utf8.encode('temporary photo fixture')
blob=sender.b64(await subtle.encrypt({name:'AES-GCM',iv},key,bytes))
const raw=await subtle.exportKey('raw',key),path=a.uid+'/'+cid+'/'+uuid()+'.bin'
await (await sender.beginUpload(cid))(path,raw,iv)
const meta={photo:{storage_path:path,key_b64:sender.b64(raw),iv_b64:sender.b64(iv)}}
readId=(await sender.sendV2('private synthetic text',cid,null,meta)).messageId
const history=structuredClone(capture)
pass('P0-A to PostgreSQL and back',!!readId)
const [clear]=await reader.receiveV2(cid)
pass('existing payload decrypts',clear.text==='private synthetic text'&&clear.decryptOk)
const read={op:'read',cid,mid:readId},attachment={...read,op:'attachment'}
const encrypted=await call(b,attachment)
const recovered=await subtle.importKey('raw',reader.unb64(clear.photo.key_b64),'AES-GCM',false,['decrypt'])
pass('attachment key in encrypted payload',Buffer.from(await subtle.decrypt({name:'AES-GCM',iv:reader.unb64(clear.photo.iv_b64)},recovered,reader.unb64(encrypted))).equals(bytes))
pass('no clear content in stored body',await one(admin,"select bool_and(position('private synthetic text' in body)=0) from vault.messages"))
await deny('message replay with fresh proof',()=>call(a,history),'23505')
await deny('nonmember cannot fetch',()=>call(c,read),/membership/)
await deny('other conversation',()=>call(b,{...read,cid:uuid()}),/membership/)
onlyCapture=true;blob=null
async function draft(){
  await sender.sendV2('race fixture',cid)
  return structuredClone(capture)
}
const base=await draft()
for(const [why,change,err] of [
  ['missing recipient',w=>w.p_envelopes.pop(),/invalid send/],
  ['duplicate recipient',w=>w.p_envelopes[1]=w.p_envelopes[0],'23505'],
  ['untrusted extra',w=>w.p_envelopes[1].recipient_device_id=legacy.did,/recipient/],
  ['wrong recipient owner',w=>w.p_envelopes[0].recipient_user_id=c.uid,/recipient/],
  ['wrong sender',w=>w.p_sender_device_id=b.did,/invalid send/],
  ['unknown ephemeral key',w=>w.p_envelopes[0].eph_pub={},/Invalid public/],
  ['reply reference',w=>w.reply=readId,/invalid send/]
]){
 const request=structuredClone(base);change(request.wire)
 await deny(why,()=>call(a,request),err)
}
await deny('existing blob reuse',()=>call(a,{...base,blob:history.blob}),'23505')
pass('all failed sends atomic',await one(admin,'select count(*)=1 from vault.messages'))
for(const op of ['edit','reply','forward','register'])
 await deny('held '+op,()=>call(a,{...read,op}),/operation held/)
// Prove actual wait on a different PostgreSQL backend before releasing the writer.
async function overlap(label,first,second,reason){
  await v1.query('begin')
  let waiting
  try{
    await first()
    waiting=second().then(()=>null,e=>e)
    let blocked=false
    for(let i=0;i<100&&!blocked;i++){
      blocked=await one(admin,'select $1::int=any(pg_blocking_pids($2::int))',[v1.processID,v2.processID])
      if(!blocked)await sleep(10)
    }
    pass(label+' lock overlap',blocked)
    await v1.query('commit')
    const error=await waiting
    pass(label+' rejected',!!error&&(reason instanceof RegExp?reason.test(error.message):error.code===reason))
  }finally{await v1.query('rollback');await waiting}
}
const left=await prep(a,base),right=await prep(a,base,other)
await overlap('concurrent duplicate',left.run,right.run,'23505')
pass('exactly one committed copy',await one(admin,'select count(*)=1 from vault.messages where client_id=$1',[base.wire.p_client_message_id]))
const preRevoke=await prep(a,await draft(),other),revoke=await prep(a,target(linked,'revoke'))
await overlap('device revocation',revoke.run,preRevoke.run,/invalid send/)
await deny('terminal approval rejection',()=>call(a,target(linked)),/target/)
await deny('revoked history access',()=>call(linked,read),/denied/)
await deny('revoked record immutable',()=>seed("update vault.devices set state='approved' where did=$1",[linked.did]),/immutable device/)
const pending=await prep(a,await draft(),other)
await admin.query('begin')
try{
 await add(c)
 const waiting=pending.run().then(()=>null,e=>e)
 let blocked=false
 for(let i=0;i<100&&!blocked;i++){
   blocked=await one(v1,'select $1::int=any(pg_blocking_pids($2::int))',[admin.processID,v2.processID])
   if(!blocked)await sleep(10)
 }
 pass('membership overlap',blocked)
 await admin.query('commit')
 pass('stale membership rejected',/invalid send/.test((await waiting)?.message))
}finally{await admin.query('rollback')}
await deny('later joiner old message',()=>call(c,read),/audience/)
await deny('later joiner old attachment',()=>call(c,attachment),/audience/)
onlyCapture=false
const next=await sender.sendV2('after membership change',cid)
pass('new member can receive later ciphertext',!!(await call(c,{...read,mid:next.messageId})).wrapped_key)
await seed('delete from vault.members where cid=$1 and uid=$2',[cid,b.uid])
await deny('removed member',()=>call(b,read),/membership/)
await add(b)
await deny('rejoined old message',()=>call(b,read),/audience/)
await deny('rejoined old attachment',()=>call(b,attachment),/audience/)
pass('original ciphertext preserved',(await call(a,read)).message_ciphertext===history.wire.p_ciphertext)
const unavailable=await device(undefined,'legacy')
await add(unavailable)
await deny('member without eligible directory evidence',()=>call(a,roster),/incomplete/)
pass('only three successful writes',await one(admin,'select count(*)=3 from vault.messages'))
console.log(count,'checks passed')
}finally{await Promise.all(connections.map(c=>c.end()))}
