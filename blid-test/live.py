"""Run only after v2 approval and installation. No session changes or token logging."""
import base64
import getpass
import json
import re
import sys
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


def main():
    if not sys.stdin.isatty():
        sys.exit("Use an interactive terminal. Never put access tokens on the command line.")
    token = getpass.getpass("Mapped synthetic TEST account access JWT (hidden): ")
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)))
    check(claims.get("iss") == base+"/auth/v1" and claims.get("role") == "authenticated"
          and claims.get("is_anonymous") is False, "TEST token preflight")
    expected = str(UUID(input("Expected synthetic fixture UUID: ").strip()))
    rpc = "blid_test_profile_v2"
    code, data = call(rpc, token)
    check(code == 200 and data == dict(environment="TEST", identity_verified=False,
          status="SYNTHETIC_TEST_ONLY", blid=expected), "own synthetic mapping")
    check(call(rpc)[0] in (401, 403, 404), "anonymous denied")
    check(call(rpc, token, {"p_user":"00000000-0000-4000-8000-000000000000"})[0]
          in (400, 403, 404), "account argument denied")
    check(call("blid_test_profile_v1", token)[0] in (401,403,404), "v1 held")
    input("Sign out this session in the TEST app. Press Enter after server confirmation. ")
    code, data = call(rpc, token)
    check(code in (401,403) or (code == 200 and data == dict(environment="TEST",
          identity_verified=False, status="NOT_AVAILABLE", blid=None)), "old JWT denied")


if __name__ == "__main__":
    main()
