"""Review-only bridge. Existing KYC DurablePolicy is injected by trusted startup.
No network listener, key discovery, token logging or database privileges.
"""
def verify_for_calling(policy, bearer):
    if not isinstance(bearer, str) or not bearer or len(bearer) > 16384:
        return None
    try:
        claims = policy.verify(bearer)
        if not isinstance(claims, dict):
            return None
        return {k: claims[k] for k in (
            "iss", "aud", "exp", "iat", "sub", "session_id", "role", "is_anonymous"
        )} | ({"nbf": claims["nbf"]} if "nbf" in claims else {})
    except Exception:
        return None
