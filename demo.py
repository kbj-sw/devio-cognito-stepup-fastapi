"""拒否、追加の認証、成功までを実際のトークンで確認する"""

import json
import os
import re
import time
from pathlib import Path

import jwt
from botocore.exceptions import ClientError

state = json.loads(Path(__file__).with_name(".state.json").read_text())
os.environ |= {k: state[k] for k in ("USER_POOL_ID", "CLIENT_ID")}

from cognito_auth import CognitoAuth, idp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from main import app  # noqa: E402

api = TestClient(app)
auth = CognitoAuth(state["CLIENT_ID"], state["USERNAME"], state["PASSWORD"], state["TOTP_SECRET"])


def show(label, tokens, challenges=None):
    c = jwt.decode(tokens["AccessToken"], options={"verify_signature": False})
    age = int(time.time()) - c["auth_time"]
    print(f"{label}: acr={c.get('acr')} amr={c.get('amr')} auth_age={age}s challenges={challenges}")


def call(method, path, tokens, **kw):
    res = api.request(method, path, headers={"Authorization": f"Bearer {tokens['AccessToken']}"}, **kw)
    print(f"  {method} {path} -> {res.status_code} {res.json()}")
    if res.status_code == 401:
        print(f"  WWW-Authenticate: {res.headers['WWW-Authenticate']}")
    return res


def expect_error(label, **kw):
    try:
        tokens, challenges = auth.sign_in(**kw)
        show(label, tokens, challenges)
    except ClientError as e:
        print(f"{label}: {e.response['Error']['Code']}: {e.response['Error']['Message']}")


transfer = {"json": {"to": "Sato", "amount": 1000}}

print("## 1. パスワードだけでサインイン")
low, ch = auth.sign_in()
show("signin", low, ch)
call("GET", "/transactions", low)
res = call("POST", "/transfers", low, **transfer)

print("## 2. 追加の認証")
target = re.search(r'acr_values="([^"]+)"', res.headers["WWW-Authenticate"])[1]
high, ch = auth.sign_in(target=target, access_token=low["AccessToken"], max_age=300)
show("step-up", high, ch)
call("POST", "/transfers", high, **transfer)

print("## 3. トークンの更新")
time.sleep(5)
refreshed = idp.initiate_auth(
    ClientId=state["CLIENT_ID"],
    AuthFlow="REFRESH_TOKEN_AUTH",
    AuthParameters={"REFRESH_TOKEN": high["RefreshToken"]},
)["AuthenticationResult"]
show("refresh", refreshed)

print("## 4. 追加の認証が通らない場合")
expect_error("already level 4", target=target, access_token=high["AccessToken"], max_age=300)
expect_error("no factor for level 2", target="urn:cognito:loa:2", access_token=low["AccessToken"])

print("## 5. 時間の経過")
show("before", high)
old, ch = auth.sign_in(target=target, access_token=high["AccessToken"], max_age=3)
show("max_age=3", old, ch)
