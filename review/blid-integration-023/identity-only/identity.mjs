// Offline display contract only. No credentials, network, storage or issuance.
export function identityView(status, profile) {
 const unavailable = {state:'NOT_AVAILABLE',blid:null,verified:false,testOnly:true};
 if (!status || status.environment !== 'TEST' || status.schema_version !== 1 || status.identity_state !== 'NOT_ISSUED' || status.blid !== null || status.person_verified !== false) return unavailable;
 if (!profile || profile.environment !== 'TEST' || profile.identity_verified !== false) return unavailable;
 if (profile.status === 'SYNTHETIC_TEST_ONLY' && typeof profile.blid === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(profile.blid)) return {state:'SYNTHETIC_TEST_ONLY',blid:profile.blid,verified:false,testOnly:true};
 if (profile.status === 'NOT_AVAILABLE' && profile.blid === null) return {state:'NOT_ISSUED',blid:null,verified:false,testOnly:true};
 return unavailable;
}
