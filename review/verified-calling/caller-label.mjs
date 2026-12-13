// Review-only display policy. Never use client input as verification evidence.
export function callerLabel(evidence, now = Date.now()) {
  if (!evidence || evidence.revoked === true) return evidence?.revoked === true ? 'REVOKED' : 'UNVERIFIED';
  if (!Number.isFinite(now) || !Number.isFinite(evidence.expiresAt) || evidence.expiresAt <= now) return 'UNVERIFIED';
  if (evidence.organizationVerified !== true || evidence.endpointVerified !== true || evidence.authorityVerified !== true) return 'UNVERIFIED';
  if (evidence.source === 'IN_APP' && evidence.callBoundSignatureVerified === true) return 'AUTHENTICATED';
  if (evidence.source === 'PSTN' && evidence.callBoundNetworkEvidenceVerified === true) return 'NETWORK VERIFIED';
  if (evidence.blidLinked === true) return 'BLID LINKED';
  return 'UNVERIFIED';
}
