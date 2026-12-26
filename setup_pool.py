"""検証用のユーザープール、アプリクライアント、TOTPを登録したユーザーを作る（--deleteで削除）"""

import json
import secrets
import sys
from pathlib import Path

import boto3
import pyotp

STATE = Path(__file__).with_name(".state.json")
idp = boto3.client("cognito-idp")

if "--delete" in sys.argv:
    idp.delete_user_pool(UserPoolId=json.loads(STATE.read_text())["USER_POOL_ID"])
    STATE.unlink()
    sys.exit("deleted")
if STATE.exists():
    sys.exit(".state.json exists")

pool_id = idp.create_user_pool(
    PoolName="stepup-demo",
    UserPoolTier="ESSENTIALS",
    Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
    AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
)["UserPool"]["Id"]
state = {"USER_POOL_ID": pool_id, "USERNAME": "suzuki", "PASSWORD": secrets.token_urlsafe(16) + "aA1!"}
STATE.write_text(json.dumps(state))
STATE.chmod(0o600)

idp.set_user_pool_mfa_config(
    UserPoolId=pool_id, SoftwareTokenMfaConfiguration={"Enabled": True}, MfaConfiguration="OPTIONAL"
)
state["CLIENT_ID"] = idp.create_user_pool_client(
    UserPoolId=pool_id,
    ClientName="stepup-demo",
    ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
)["UserPoolClient"]["ClientId"]
idp.admin_create_user(UserPoolId=pool_id, Username=state["USERNAME"], MessageAction="SUPPRESS")
idp.admin_set_user_password(UserPoolId=pool_id, Username=state["USERNAME"], Password=state["PASSWORD"], Permanent=True)

# TOTPはユーザー自身のアクセストークンで登録する
token = idp.initiate_auth(
    ClientId=state["CLIENT_ID"],
    AuthFlow="USER_AUTH",
    AuthParameters={
        "USERNAME": state["USERNAME"],
        "PREFERRED_CHALLENGE": "PASSWORD",
        "PASSWORD": state["PASSWORD"],
    },
)["AuthenticationResult"]["AccessToken"]
state["TOTP_SECRET"] = idp.associate_software_token(AccessToken=token)["SecretCode"]
status = idp.verify_software_token(AccessToken=token, UserCode=pyotp.TOTP(state["TOTP_SECRET"]).now())["Status"]
STATE.write_text(json.dumps(state))
print("tier: ESSENTIALS / mfa: OPTIONAL / totp:", status)
