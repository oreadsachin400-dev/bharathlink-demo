import {callerLabel} from './caller-label.mjs';
// Presentation only: input must come from a trusted server response bound to this call.
// No identity proof or signature verification is performed by this renderer.
export function renderCallerCard(root, evidence, expectedCallId, now=Date.now()) {
  const valid = typeof expectedCallId === 'string' && expectedCallId.length > 0 && evidence?.callId === expectedCallId;
  const status = callerLabel(valid ? evidence : null, now);
  const doc = root.ownerDocument;
  root.replaceChildren();
  const add = (tag, value) => { const el=doc.createElement(tag); el.textContent=value; root.append(el); };
  const clean = v => typeof v==='string' ? v.trim().slice(0,160) : '';
  const show = valid && ['AUTHENTICATED','NETWORK VERIFIED','BLID LINKED'].includes(status);
  add('h2', show ? clean(evidence.organizationName)||'Organisation name unavailable' : 'Incoming call');
  add('p', status);
  if(show) {
    add('p', 'Department: '+(clean(evidence.department)||'Not provided'));
    add('p', 'Authority: '+(clean(evidence.authority)||'Not provided'));
  }
  add('p', 'Verified does not mean safe. Unverified does not mean scam.');
  return status;
}
