import assert from 'node:assert/strict'
import vm from 'node:vm'
import {readFileSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {webcrypto as crypto} from 'node:crypto'
import {server} from './server.mjs'
import {createDeviceHolderAdapter} from './device-holder-adapter.mjs'

const html=readFileSync(new URL('../../../index.html',import.meta.url),'utf8')
const original=execFileSync('git',['cat-file','blob','f69843734709bf1205435efaad1fc7fb3c62daad'],{encoding:'utf8',maxBuffer:16e6})
const start='const E2EEBackend = '
const source=html.slice(html.indexOf(start),html.indexOf('})(null);',html.indexOf(start))+9)
const old=original.slice(original.indexOf(start),original.indexOf('\n};',original.indexOf(start))+3)
let n=0
function ok(name,condition){assert.ok(condition,name);console.log(++n,name)}
async function denied(name,fn,re=/Denied/){
  await assert.rejects(async()=>fn(),re)
  ok(name,true)
}
new vm.Script(html.split('<script>')[1].split('</script>')[0])
ok('browser syntax and no legacy registration or alternate read',!/(register_e2ee_v2_device|\/rest\/v1\/messaging_devices|__v7local|_activatePromise|E2EEBackend\.getLocal\()/.test(html))
const sessions=new Map(),devices=new Map(),groups=new Map()
const service=server({sessions,devices,groups})
function run(code,ctx){return vm.runInNewContext(code+'\nE2EEBackend',ctx)}
async function fixture(user){
  const id=crypto.randomUUID(),token=crypto.randomUUID()
  const kp=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},false,['deriveBits'])
  const pub=await crypto.subtle.exportKey('jwk',kp.publicKey)
  const local={userId:user,deviceId:id,privateKey:kp.privateKey,publicJwk:pub}
  const binding={user,device:id,expires:Date.now()+600000,active:true,recoveryHold:false,proofVerified:true}
  const d={owner:user,trusted:true,revoked:false,pub}
  sessions.set(token,binding)
  devices.set(id,d)
  const auth={accessToken:token,authEpoch:1,currentAuthUser:async()=>({id:user}),headers:()=>({})}
  const hook={}
  const gateway={open(...args){
    const c=service.open(...args)
    return {...c,roster:cid=>hook.roster?hook.roster(c.roster(cid)):c.roster(cid),
      send(...args){hook.args=structuredClone(args);hook.before?.();return c.send(...args)},
      read(q){const page=c.read(q);return hook.page?hook.page(page):page},
      verifyPage:(q,page)=>c.verifyPage(q,page)}
  }}
  const ctx={crypto,structuredClone,TextDecoder,TextEncoder,performance,btoa,atob,Supabase:auth,
    LocationShare:{sanitize:()=>null},ContactShare:{sanitize:()=>null}}
  const held=run(source,{...ctx})
  // Only this isolated VM binds a server. No application switch or global override.
  const api=run(source.replace('})(null);','})(gateway);'),{...ctx,gateway})
  api.getLocal=async()=>local
  api.bindUploadedEncryptedMedia=async()=>{}
  return {auth,ctx,held,api,hook,d,binding,local,token,user,id,channel:()=>service.open(token,user,id,pub)}
}
const a=await fixture('A'),b=await fixture('B'),b2=await fixture('B'),c=await fixture('C')
const direct={members:new Map([['A',1],['B',1]]),epoch:1}
const group=structuredClone(direct)
groups.set('direct',direct)
groups.set('group',group)
for(const op of [()=>a.held.activate(),()=>a.held.sendV2('text','direct'),()=>a.held.receiveV2('direct')])
  await denied('unbound browser held',op,/security hold/)
const noop=()=>assert.fail('unexpected approval path')
const adapter=createDeviceHolderAdapter(Object.fromEntries(
  ['currentUser','readLocalDevice','isActiveDevice','getSigningKey','proveExistingDevice','getTrustStatus','beginChallenge','completeChallenge'].map(k=>[k,noop])))
await denied('existing continuity release stays disabled',()=>adapter.prove({confirmedByUser:true}),/SECURITY_HOLD/)
const lookup=a.api.getLocal
for(const bad of [null,b.local,{...a.local,privateKey:b.local.privateKey},{...a.local,publicJwk:b.local.publicJwk}]){
  a.api.getLocal=async()=>bad
  await denied('missing, wrong account or mismatched key',()=>a.api.activate(),/Existing device|mismatch|Denied/)
}
a.api.getLocal=lookup
for(const [o,k,v] of [[a.d,'trusted',false],[a.d,'revoked',true],[a.binding,'active',false],
  [a.binding,'expires',0],[a.binding,'recoveryHold',true],[a.binding,'proofVerified',false]]){
  const prior=o[k];o[k]=v
  await denied('reject '+k,()=>a.api.activate())
  o[k]=prior
}
const pending=a.api.activate()
a.auth.accessToken=b.token
a.auth.authEpoch++
a.auth.currentAuthUser=async()=>({id:b.user})
a.api.getLocal=async()=>b.local
const concurrent=a.api.activate()
await denied('cancel old activation',()=>pending,/Session changed/)
ok('concurrent account gets own key',(await concurrent).privateKey===b.local.privateKey)
a.auth.accessToken=a.token
a.auth.authEpoch++
a.auth.currentAuthUser=async()=>({id:a.user})
a.api.getLocal=lookup
const change=a.api.activate()
a.auth.authEpoch++
await denied('same token session epoch changed',()=>change,/Session changed/)
const send=()=>a.api.sendV2('synthetic','direct')
const receive=()=>b.api.receiveV2('direct')
for(const mutate of [x=>x.pop(),x=>x.splice(1),x=>x.push(x[0]),x=>x[1]=x[0],
  x=>x[0].user_id='C',x=>x[1].public_key_jwk=c.local.publicJwk]){
  a.hook.roster=r=>{mutate(r.devices);return r}
  await denied('client rejects inconsistent roster',send,/roster/)
}
delete a.hook.roster
a.hook.before=()=>{b2.d.revoked=true}
await denied('revocation between roster and send',send)
b2.d.revoked=false
a.hook.before=()=>direct.epoch++
await denied('concurrent membership epoch change',send)
delete a.hook.before
const sent=await send()
ok('sender and both recipient devices',sent.envelopeCount===3)
for(const x of [a,b,b2])ok('direct decrypt '+x.user,(await x.api.receiveV2('direct'))[0].text==='synthetic')
await denied('unrelated account',()=>c.api.receiveV2('direct'))
const [version,op,wire]=a.hook.args
const channel=a.channel()
await denied('server replay',()=>channel.send(version,op,wire))
for(const change of [p=>p.p_envelopes.pop(),p=>p.p_envelopes.push(p.p_envelopes[0]),
  p=>p.p_sender_device_id=b.id,p=>p.p_envelopes[0].recipient_user_id='C',p=>p.p_conversation_id='group']){
  const p=structuredClone(wire)
  p.p_client_message_id=crypto.randomUUID()
  change(p)
  await denied('server rejects altered request',()=>channel.send(version,op,p))
}
for(const [name,fn] of [['scope',r=>r[0].conversation_id='group'],['duplicate',r=>r.push(r[0])],
  ['relabel',r=>r[0].message_id='other'],['corrupt',r=>r[0].wrapped_key='AA==']]){
  b.hook.page=r=>{fn(r);return r}
  await denied(name,receive,/Invalid scope|Denied/)
}
delete b.hook.page
ok('history remains readable on refresh',(await receive()).length===1)
const reader=run(old,{...b.ctx})
reader.activate=async()=>b.local
reader.rpc=async(_,q)=>b.channel().read(q)
ok('legacy reader opens corrected message',(await reader.receiveV2('direct'))[0].text==='synthetic')
const writer=run(old,{...a.ctx})
writer.activate=async()=>a.local
writer.conversationForSend=async()=>({conversation_id:'direct'})
writer.rpc=async(name,p)=>name==='get_conversation_messaging_devices'?channel.roster('direct').devices:channel.send(version,name,p)
await writer.sendV2('old message','direct')
ok('corrected reader opens legacy message',(await receive()).some(r=>r.text==='old message'))
const bytes=Buffer.from('synthetic attachment')
const objects=new Map()
const marker='const uploadEncryptedMedia=async'
const pos=html.indexOf(marker)
const upload=vm.runInNewContext(html.slice(pos,html.indexOf('\n',pos))+'\nuploadEncryptedMedia',
  {...a.ctx,E2EEBackend:{...a.api,registerUploadedEncryptedMedia:async()=>{}},conversationId:'group',
    CONFIG:{SUPABASE_URL:'https://offline.invalid'},fetch:async(url,o)=>{
      objects.set(url.split('encrypted-media/')[1],o.body);return {ok:true}
    }})
const meta={document:{data:'data:application/octet-stream;base64,'+bytes.toString('base64')}}
for(const kind of ['photo','audio','video'])meta[kind]=await upload(new File([bytes],kind),kind)
meta.audio.voice_note=true
await a.api.sendV2('group text','group',null,meta)
const [msg]=await b.api.receiveV2('group')
ok('group document and voice metadata',msg.document.data===meta.document.data&&msg.audio.voice_note)
for(const kind of ['photo','audio','video']){
  const m=msg[kind],ct=objects.get(m.storage_path)
  const key=await crypto.subtle.importKey('raw',Buffer.from(m.key_b64,'base64'),'AES-GCM',false,['decrypt'])
  const params={name:'AES-GCM',iv:Buffer.from(m.iv_b64,'base64')}
  ok(kind+' decrypt',Buffer.from(await crypto.subtle.decrypt(params,key,ct)).equals(bytes))
  const changed=Buffer.from(ct);changed[0]^=1
  await denied(kind+' tamper',()=>crypto.subtle.decrypt(params,key,changed),/OperationError/)
}
const last=html.lastIndexOf(marker)
const uploadDirect=vm.runInNewContext(html.slice(last,html.indexOf('\n    };',last)+7)+'\nuploadEncryptedMedia',
  {...a.ctx,E2EEBackend:{...a.api,registerUploadedEncryptedMedia:async()=>{}},conversationId:'direct',
    bound:{conversation_id:'direct'},CONFIG:{SUPABASE_URL:'https://offline.invalid'},
    fetch:async(url,o)=>{objects.set(url.split('encrypted-media/')[1],o.body);return {ok:true}}})
const photo=await uploadDirect(new File([bytes],'direct'),'photo')
await a.api.sendV2('photo','direct',null,{photo})
ok('legacy reader opens direct photo descriptor',(await reader.receiveV2('direct')).some(r=>r.photo?.key_b64===photo.key_b64))
await writer.sendV2('legacy media','direct',null,{photo})
ok('legacy photo descriptor retained',(await receive()).some(r=>r.text==='legacy media'&&r.photo?.key_b64===photo.key_b64))
const staged=await upload(new File([bytes],'pending'),'photo')
group.members.set('C',1)
group.epoch++
await denied('prior photo key cannot be silently reused',()=>a.api.sendV2('copy','group',null,{photo:msg.photo}),/Fresh attachment/)
await denied('membership changed during upload',()=>a.api.sendV2('pending','group',null,{photo:staged}),/Fresh attachment/)
await denied('edit held',()=>a.api.editV2(msg,'later'),/held/)
await denied('reply held',()=>a.api.sendV2('quote','group',msg),/held/)
await denied('forward held',()=>a.api.sendV2('forward','group',null,{forwarded:true}),/held/)
await denied('server rejects edit',()=>channel.send(version,'edit_my_encrypted_message',wire))
ok('new member sees no old media',(await c.api.receiveV2('group')).length===0)
await a.api.sendV2('new','group')
const visible=await c.api.receiveV2('group')
ok('new member only sees later group send',visible.length===1&&visible[0].text==='new')
group.members.set('B',2)
group.epoch++
ok('rejoined member cannot load prior group history',(await b.api.receiveV2('group')).length===0)
b.d.revoked=true
await denied('revoked read',receive)
ok('revoked device excluded from next send',(await send()).envelopeCount===2)
const fixed=a.api.uuid()
a.api.uuid=()=>fixed
const simultaneous=await Promise.allSettled([send(),send()])
ok('concurrent duplicate id accepted once',simultaneous.filter(x=>x.status==='fulfilled').length===1&&
  simultaneous.find(x=>x.status==='rejected')?.reason.message==='Denied')
a.hook.roster=r=>{a.auth.authEpoch++;return r}
await denied('session changed during send',send,/Session changed/)
delete a.hook.roster
b2.hook.page=r=>{b2.binding.active=false;return r}
await denied('session revoked before returning plaintext',()=>b2.api.receiveV2('direct'))
console.log(n,'offline checks passed')
