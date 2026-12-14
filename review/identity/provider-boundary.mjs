// Review only: no provider configured, no database writes, no issuance.
export function identityProviderBoundary() {
  return Object.freeze({ outcome: 'UNAVAILABLE', action: 'PENDING', blid: null, personVerified: false, issuanceAllowed: false });
}
