import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
const html=readFileSync(process.argv[2],'utf8');
for(const kind of ['Voice','Video']){
 const block=html.slice(html.indexOf('  e2ee'+kind+'CallChannel('));
 const snippet=block.slice(block.indexOf('const getMedia=async constraints=>'),block.indexOf('let ws=null'));
 assert(snippet.includes('checkParticipants'));
 let peer='target',live=true,opened=0,stopped=0,now=10,after=()=>{},member=true;
 const capture=runInNewContext('(()=>{'+snippet+'return getMedia})()',{
   conversationId:'room',resolvePeerUserId:async()=> 'target',callId:'id',mediaGeneration:0,
   closed:false,joined:true,lease:{valid:()=>live},Date:{now:()=>now},setTimeout,clearTimeout,
   Supabase:{accessToken:'fixture',authSubject:()=> 'me',currentAuthUser:async()=>({id:'me'})},
   E2EEBackend:{enrollmentFence:()=>()=>assert(live),backendDirectConversation:async()=>member?{conversation_id:'room',peer_user_id:peer}:null},
   navigator:{mediaDevices:{getUserMedia:async()=>{opened++;after();return {getTracks:()=>[{stop(){stopped++}}]}}}}
 });
 member=false;await assert.rejects(capture({}));
 member=true;peer='other';await assert.rejects(capture({}));assert.equal(opened,0);
 peer='target';after=()=>{live=false};await assert.rejects(capture({}));assert.equal(stopped,1);
 live=true;after=()=>{now+=4000};await assert.rejects(capture({}));assert.equal(stopped,2);
 after=()=>{};assert(await capture({}));assert.equal(opened,3);
 console.log(kind,'PASS removed membership, wrong peer, retirement, slow permission, matched participant');
}
