"""Run only after v2 approval and installation. No session changes or token logging."""
import base64
import getpass
import json
import re
import sys
import time
from pathlib import Path
from urllib import request, error
from uuid import UUID

base = "https://fsdusofbpwdrdvgexxyw.supabase.co"
source = Path(__file__).with_name("build.mjs").read_text()
key = re.search(r"const key = '(sb_publishable_[\w-]+)'", source)[1]


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def call(name, token=None, args=None):
    headers = {"apikey": key, "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer "+token
    req = request.Request(base+"/rest/v1/rpc/"+name, json.dumps(args or {}).encode(), headers)
    try:
        with request.build_opener(NoRedirect).open(req, timeout=15) as res:
            return res.status, json.load(res)
    except error.HTTPError as exc:
        return exc.code, None


def check(ok, name):
    if not ok:
        sys.exit("FAIL "+name)
    print("PASS", name)


def fixture(label):
    token = getpass.getpass(f"Synthetic TEST account {label} access JWT (hidden): ")
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)))
    check(claims.get("iss") == base+"/auth/v1" and claims.get("role") == "authenticated"
          and claims.get("is_anonymous") is False and claims["exp"] > time.time(),
          "TEST token preflight "+label)
    expected = str(UUID(input(f"Expected synthetic BLID {label}: ").strip()))
    return token, str(UUID(claims["sub"])), expected, claims["exp"]


def main():
    if not sys.stdin.isatty():
        sys.exit("Use an interactive terminal. Never put access tokens on the command line.")
    a, b = fixture("A"), fixture("B")
    check(a[1] != b[1] and a[2] != b[2], "distinct synthetic accounts and BLIDs")
    rpc = "blid_test_profile_v2"
    check(call(rpc)[0] in (401, 403), "anonymous denied")
    check(call(rpc, "invalid")[0] == 401, "invalid token denied")
    for label, own, other in (("A", a, b), ("B", b, a)):
        code, data = call(rpc, own[0])
        check(code == 200 and data == dict(environment="TEST", identity_verified=False,
              status="SYNTHETIC_TEST_ONLY", blid=own[2]), "own synthetic mapping "+label)
        check(call(rpc, own[0], {"p_user":other[1]})[0] in (400,403,404),
              "other account selector denied "+label)
        check(call("blid_test_profile_v1", own[0])[0] in (401,403,404), "v1 held "+label)
    input("Sign out A in the TEST app. Press Enter after server confirmation. ")
    code, data = call(rpc, a[0])
    check(time.time() < a[3] and (code in (401,403) or (code == 200 and data == dict(
          environment="TEST", identity_verified=False, status="NOT_AVAILABLE", blid=None))),
          "revoked A denied before expiry")
    check(time.time() < b[3] and call(rpc, b[0])[1] == dict(environment="TEST",
          identity_verified=False, status="SYNTHETIC_TEST_ONLY", blid=b[2]), "B remains mapped")
    print("Keep B signed in. Waiting for the original signed JWT to expire naturally.")
    time.sleep(max(0, b[3]+65-time.time()))
    check(call(rpc, b[0])[0] == 401, "expired B denied by API")
    print("Sign out B on the TEST device.")


if __name__ == "__main__":
    main()
