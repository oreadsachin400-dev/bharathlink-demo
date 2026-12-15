import {createAtomicBootstrap} from './atomic-bootstrap-adapter.mjs';
// Fail closed until a separately approved private transport is installed.
// No service-role RPC, client credentials, or implicit release.
export function createBackend({authenticate,loadApprovedChallenge,finishBootstrap}){
 const run=createAtomicBootstrap({authenticate,loadApprovedChallenge,finishBootstrap});
 return async function handle(token,nonce,proof){
  const RELEASED=false;
  if(!RELEASED)return {status:'UNAVAILABLE'};
  return run(token,nonce,proof);
 };
}
