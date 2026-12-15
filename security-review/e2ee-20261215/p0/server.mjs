// Offline server boundary. Only fixture-owned state, no HTTP endpoints or enrollment.
import {randomUUID,createPublicKey} from 'node:crypto'
const requireTrue=value=>{if(!value)throw Error('Denied')}
const identity=j=>{
  requireTrue(j?.kty==='EC'&&j.crv==='P-256'&&!('d' in j))
  return createPublicKey({key:j,format:'jwk'}).export({format:'der',type:'spki'}).toString('base64')
}
function binary(s,n){
  requireTrue(typeof s==='string'&&s.length>0)
  const b=Buffer.from(s,'base64')
  requireTrue(b.toString('base64')===s&&(n?b.length===n:b.length>=16))
}
export function server({sessions,devices,groups}){
  const messages=new Map()
  function open(token,user,id,pub){
    const binding=sessions.get(token),pin=identity(pub)
    function check(){
      const d=devices.get(id)
      requireTrue(binding&&binding===sessions.get(token)&&binding.user===user&&binding.device===id&&
        binding.proofVerified===true&&binding.active===true&&binding.expires>Date.now()&&binding.recoveryHold===false&&
        d?.trusted===true&&d.revoked===false&&d.owner===user&&identity(d.pub)===pin)
    }
    check()
    function snapshot(cid){
      check()
      const group=groups.get(cid)
      requireTrue(group?.members.has(user)&&group.members.size>=2&&Number.isSafeInteger(group.epoch))
      const list=[],keys=new Set()
      for(const owner of group.members.keys()){
        const start=list.length
        for(const [device_id,d] of devices){
          if(d.owner!==owner||d.revoked===true)continue
          const key=identity(d.pub)
          requireTrue(d.trusted===true&&d.revoked===false&&!keys.has(key))
          keys.add(key)
          list.push({user_id:owner,device_id,public_key_jwk:structuredClone(d.pub)})
        }
        requireTrue(list.length>start)
      }
      return {manifest:list,version:JSON.stringify([cid,group.epoch,list])}
    }
    return {
      check,
      roster(cid){
        const s=snapshot(cid)
        return {...s,devices:structuredClone(s.manifest)}
      },
      // Synchronous check and append in one process. No await between them.
      send(version,operation,request){
        requireTrue(operation==='send_encrypted_message_v2')
        const p=structuredClone(request),cid=p.p_conversation_id
        const current=snapshot(cid)
        requireTrue(current.version===version&&id===p.p_sender_device_id)
        requireTrue(typeof p.p_client_message_id==='string'&&p.p_client_message_id.length>0)
        const nonce=JSON.stringify([user,p.p_client_message_id])
        requireTrue(!messages.has(nonce))
        binary(p.p_ciphertext)
        binary(p.p_iv,12)
        const expected=new Map(current.manifest.map(d=>[d.device_id,d.user_id]))
        requireTrue(Array.isArray(p.p_envelopes))
        for(const e of p.p_envelopes){
          requireTrue(e.encryption_version===2&&expected.has(e.recipient_device_id)&&
            expected.get(e.recipient_device_id)===e.recipient_user_id)
          identity(e.eph_pub)
          binary(e.iv,12)
          binary(e.ciphertext,48)
          expected.delete(e.recipient_device_id)
        }
        requireTrue(expected.size===0)
        const message_id=randomUUID()
        messages.set(nonce,{p,message_id,user,id,created_at:new Date().toISOString(),
          sender:structuredClone(devices.get(id).pub),audience:new Map(current.manifest.map(d=>
            [d.device_id,[identity(d.public_key_jwk),groups.get(cid).members.get(d.user_id)]]))})
        return message_id
      },
      verifyPage(query,batch){
        requireTrue(JSON.stringify(this.read(query))===JSON.stringify(batch))
      },
      read({p_device_id,p_conversation_id:cid,p_limit,p_before_created_at,p_before_message_id}){
        snapshot(cid)
        requireTrue(id===p_device_id&&Number.isInteger(p_limit)&&p_limit>=1&&p_limit<=50)
        const rows=[]
        for(const m of messages.values()){
          const p=m.p,a=m.audience.get(id)
          if(p.p_conversation_id!==cid||!a||a[0]!==pin||a[1]!==groups.get(cid).members.get(user))continue
          const e=p.p_envelopes.find(x=>x.recipient_device_id===id&&x.recipient_user_id===user)
          if(!e)continue
          if(p_before_created_at&&(m.created_at>p_before_created_at||
             (m.created_at===p_before_created_at&&m.message_id>=p_before_message_id)))continue
          rows.push({conversation_id:cid,message_id:m.message_id,created_at:m.created_at,
            client_message_id:p.p_client_message_id,sender_id:m.user,sender_device_id:m.id,
            sender_public_key_jwk:m.sender,eph_pub:e.eph_pub,wrap_iv:e.iv,wrapped_key:e.ciphertext,
            message_iv:p.p_iv,message_ciphertext:p.p_ciphertext})
        }
        return structuredClone(rows.sort((a,b)=>b.created_at.localeCompare(a.created_at)||
          b.message_id.localeCompare(a.message_id)).slice(0,p_limit))
      }
    }
  }
  return {open}
}
