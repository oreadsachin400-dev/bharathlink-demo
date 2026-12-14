import test from 'node:test';
import assert from 'node:assert/strict';
import {deviceRegistrationStatus as status} from './device-registration-boundary.mjs';
const pending={schema_version:1,environment:'TEST',identity_state:'NOT_ISSUED',blid:null,person_verified:false};
for(const [name,input,expected] of [
 ['pending',pending,'IDENTITY_PROVIDER_PENDING'],
 ['missing',null,'SECURITY_HOLD'],
 ['empty',{},'SECURITY_HOLD'],
 ['production',{...pending,environment:'PRODUCTION'},'SECURITY_HOLD'],
 ['issued',{...pending,identity_state:'ISSUED',blid:'synthetic',person_verified:true},'SECURITY_HOLD'],
 ['forged flags',{...pending,canApproveDevice:true,deviceTrusted:true},'IDENTITY_PROVIDER_PENDING']
]) test(name,()=>{const result=status(input);assert.equal(result.state,expected);for(const key of ['canRequestRegistration','canApproveDevice','deviceTrusted','e2eeReady'])assert.equal(result[key],false);assert.ok(Object.isFrozen(result));});
