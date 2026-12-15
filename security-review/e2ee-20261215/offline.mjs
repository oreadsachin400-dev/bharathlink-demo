// Run with Node 24 from the review checkout. No application startup or external IO.
import {execFileSync} from 'node:child_process'
import {webcrypto as crypto} from 'node:crypto'
import vm from 'node:vm'
import assert from 'node:assert/strict'
const blob='f69843734709bf1205435efaad1fc7fb3c62daad'
const html=execFileSync('git',['cat-file','blob',blob],{encoding:'utf8',maxBuffer:16e6})
const start=html.indexOf('const E2EEBackend = {')
const code=html.slice(start,html.indexOf('\n};',start)+3)
let roster=[],wire,rows,posts=0,checks=0
const objects=new Map()
function check(name,result){
  assert.ok(result,name)
  console.log(++checks,name)
}
async function device(id){
  let local
  const Supabase={accessToken:'fixture',currentAuthUser:async()=>({id}),headers:()=>({}),
    async request(path,opt){
      assert.equal(path,'/rest/v1/messaging_devices')
      assert.equal(opt.method,'POST')
      const p=JSON.parse(opt.body)
      assert.equal(p.user_id,id)
      assert.equal(p.public_key_jwk.d,undefined)
      posts++
      return [{id:crypto.randomUUID()}]
    }}
  const ctx={crypto,TextEncoder,TextDecoder,btoa,atob,performance,Supabase,
    LocationShare:{sanitize:()=>null},ContactShare:{sanitize:()=>null},
    CONFIG:{SUPABASE_URL:'https://offline.invalid'},conversationId:'group',bound:{conversation_id:'direct'},
    fetch:async(url,opt)=>{
      const prefix='https://offline.invalid/storage/v1/object/encrypted-media/'
      assert.ok(url.startsWith(prefix))
      objects.set(url.slice(prefix.length),Buffer.from(opt.body))
      return {ok:true}
    }}
  const api=ctx.E2EEBackend=vm.runInNewContext(code+'\nE2EEBackend',ctx)
  api.getLocal=async()=>local
  api.putLocal=async(_,v)=>{local=v}
  api.conversationForSend=async conversation_id=>({conversation_id})
  api.registerUploadedEncryptedMedia=api.bindUploadedEncryptedMedia=async()=>{}
  api.rpc=async(name,p)=>{
    switch(name){
      case 'is_my_messaging_device_active': return roster.some(d=>d.device_id===p.p_device_id)
      case 'get_conversation_messaging_devices':return roster
      case 'send_encrypted_message_v2':
      case 'edit_my_encrypted_message':wire=structuredClone(p);return 'mid'
      case 'get_my_encrypted_messages_v2_for_conversation':return rows
      default:throw Error(name)
    }
  }
  const key=await api.activate()
  const entry={device_id:key.deviceId,user_id:id,public_key_jwk:key.publicJwk}
  roster.push(entry)
  return {api,key,entry,ctx}
}
const a=await device('A'),b=await device('B'),b2=await device('B')
check('non-exportable long-term private key',!b.key.privateKey.extractable)
check('missing keys caused registration attempts',posts===3)
function row(d,w=wire){
  const e=w.p_envelopes.find(x=>x.recipient_device_id===d.entry.device_id)
  return {message_id:'mid',created_at:new Date().toISOString(),conversation_id:w.p_conversation_id,
    sender_id:'A',sender_device_id:w.p_sender_device_id,sender_public_key_jwk:a.key.publicJwk,
    client_message_id:w.p_client_message_id,eph_pub:e.eph_pub,wrapped_key:e.ciphertext,
    wrap_iv:e.iv,message_iv:w.p_iv,message_ciphertext:w.p_ciphertext}
}
async function read(d,r,scope=r.conversation_id){
  rows=[r]
  return (await d.api.receiveV2(scope))[0]
}
const secret='synthetic message 421'
await a.api.sendV2(secret,'direct')
const old=row(b)
check('three wraps including sender',wire.p_envelopes.length===3)
for(const d of [a,b,b2])check('round trip '+d.entry.user_id,(await read(d,row(d))).text===secret)
check('wrong device rejected',!(await read(b2,old)).decryptOk)
for(const field of ['message_ciphertext','wrapped_key','sender_id','client_message_id','conversation_id']){
  const s=old[field]
  check('reject altered '+field,!(await read(b,{...old,[field]:(s[0]==='A'?'B':'A')+s.slice(1)})).decryptOk)
}
rows=[old,old]
check('GAP duplicate rows both decrypted',(await b.api.receiveV2('direct')).filter(x=>x.decryptOk).length===2)
check('GAP accepted valid row outside requested scope',(await read(b,old,'group')).decryptOk)
await a.api.sendV2(secret,'direct')
check('fresh ciphertext',wire.p_ciphertext!==old.message_ciphertext)
check('old envelope still readable after later send',(await read(b,old)).text===secret)
const c=await device('C')
check('new member cannot open B envelope',!(await read(c,old)).decryptOk)
const bytes=Buffer.from('fictional file contents 123')
for(const scope of ['direct','group']){
  const marker='const uploadEncryptedMedia=async'
  const pos=scope==='group'?html.indexOf(marker):html.lastIndexOf(marker)
  const end=scope==='group'?html.indexOf('\n',pos):html.indexOf('\n    };',pos)+7
  const upload=vm.runInNewContext(html.slice(pos,end)+'\nuploadEncryptedMedia',{...a.ctx})
  if(scope==='direct')roster=roster.filter(x=>x!==c.entry)
  else roster.push(c.entry)
  const meta={document:{data:'data:application/octet-stream;base64,'+bytes.toString('base64')}}
  for(const kind of ['photo','video','audio'])meta[kind]=await upload(new File([bytes],kind),kind)
  await a.api.sendV2(secret,scope,null,meta)
  const msg=await read(scope==='group'?c:b,row(scope==='group'?c:b))
  check(scope+' inline document',msg.document.data===meta.document.data)
  const serialized=JSON.stringify(wire)
  check(scope+' ciphertext RPC',![secret,meta.document.data,...['photo','video','audio'].map(k=>meta[k].key_b64)].some(s=>serialized.includes(s)))
  for(const kind of ['photo','video','audio']){
    const m=msg[kind],ct=objects.get(m.storage_path)
    const key=await crypto.subtle.importKey('raw',Buffer.from(m.key_b64,'base64'),'AES-GCM',false,['decrypt'])
    const opts={name:'AES-GCM',iv:Buffer.from(m.iv_b64,'base64')}
    const recovered=await crypto.subtle.decrypt(opts,key,ct)
    check(scope+' '+kind+' bytes',!ct.includes(bytes)&&bytes.equals(Buffer.from(recovered)))
    const bad=Buffer.from(ct)
    bad[0]^=1
    await assert.rejects(crypto.subtle.decrypt(opts,key,bad),{name:'OperationError'})
    check(scope+' '+kind+' tamper rejected',true)
  }
}
const prior=row(b)
const newcomer=await device('D')
await a.api.editV2(await read(b,prior),'edit')
const edited={...wire,p_conversation_id:'group',p_client_message_id:prior.client_message_id}
check('GAP edit rewraps previous media for new roster member',(await read(newcomer,row(newcomer,edited))).photo.key_b64=== (await read(b,prior)).photo.key_b64)
roster=roster.filter(x=>x!==b.entry)
await a.api.sendV2(secret,'group')
check('removed device excluded from next send',wire.p_envelopes.every(e=>e.recipient_device_id!==b.key.deviceId))
const before=posts
await b.api.activate()
check('GAP inactive device prompts new POST without user action',posts===before+1)
roster=[a.entry]
await a.api.sendV2(secret,"direct")
check("GAP sender-only roster reached mock send",wire.p_envelopes.length===1)
const first=a.api.activate()
a.ctx.Supabase.currentAuthUser=async()=>({id:"other"})
const second=a.api.activate()
check("GAP concurrent activation reused first account key object",(await first)===(await second))
console.log(checks,'observations confirmed, including gaps')
