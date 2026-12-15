// TEST presentation only. Never accepts real-world identity claims.
export function renderSyntheticCaller(root, response, requestCallId, expectedCallId, now=Date.now()) {
 const valid = typeof expectedCallId==='string' && /^[0-9a-f-]{36}$/i.test(expectedCallId) && requestCallId===expectedCallId;
 const synthetic=response?.origin==='SYNTHETIC_TEST_ONLY' && response?.telecom_verified===false && response?.identity_verified===false;
 const revoked=valid && synthetic && response.status==='REVOKED';
 const accepted=valid && synthetic && response.status==='AUTHENTICATED' && response.source==='SIMULATED_IN_APP' && response.authority==='CURRENT' && typeof response.expires==='number' && Number.isFinite(response.expires) && response.expires*1000>now;
 root.replaceChildren();
 const add=(tag,value)=>{const e=root.ownerDocument.createElement(tag);e.textContent=value;root.append(e);};
 const clean=v=>typeof v==='string'?v.trim().slice(0,160):'';
 add('h2','SYNTHETIC TEST — Incoming caller');
 add('p',revoked?'REVOKED':accepted?'AUTHENTICATED — TEST ONLY':'UNVERIFIED');
 if(accepted){for(const [label,key] of [['Organisation','organisation'],['Department','department'],['Role','role'],['Branch','branch'],['Authority','authority'],['Declared purpose','declaredPurpose']])add('p',label+': '+(clean(response[key])||'Not provided'));}
 add('p','No real person or telecom verification. Verified does not mean safe.');
 return revoked?'REVOKED':accepted?'AUTHENTICATED_TEST':'UNVERIFIED';
}
