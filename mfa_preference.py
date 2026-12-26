"""TOTPをMFAとして有効にしたユーザーと、コードを間違えた場合、付けなかった場合を確認する"""

import json
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from cognito_auth import CognitoAuth, idp

state = json.loads(Path(__file__).with_name(".state.json").read_text())
auth = CognitoAuth(state["CLIENT_ID"], state["USERNAME"], state["PASSWORD"], state["TOTP_SECRET"])
admin = boto3.client("cognito-idp")


def set_mfa(enabled: bool) -> None:
    admin.admin_set_user_mfa_preference(
        UserPoolId=state["USER_POOL_ID"],
        Username=state["USERNAME"],
        SoftwareTokenMfaSettings={"Enabled": enabled, "PreferredMfa": enabled},
    )


def start(**params) -> dict:
    return idp.initiate_auth(
        ClientId=state["CLIENT_ID"], AuthFlow="USER_AUTH", AuthParameters={"USERNAME": state["USERNAME"], **params}
    )


password = {"PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": state["PASSWORD"]}
low, _ = auth.sign_in()

wrong = "000000" if auth.totp.now() != "000000" else "111111"
for label, answer in (("コードなし", {}), ("間違ったコード", {"SOFTWARE_TOKEN_MFA_CODE": wrong})):
    print(f"## 追加の認証: {label}")
    res = start(TARGET_ACR_VALUES="urn:cognito:loa:4", ACCESS_TOKEN=low["AccessToken"])
    try:
        idp.respond_to_auth_challenge(
            ClientId=state["CLIENT_ID"],
            ChallengeName=res["ChallengeName"],
            Session=res["Session"],
            ChallengeResponses={"USERNAME": state["USERNAME"], "ANSWER": "SOFTWARE_TOKEN_MFA", **answer},
        )
    except ClientError as e:
        print(f"{e.response['Error']['Code']}: {e.response['Error']['Message']}")

for enabled in (False, True):
    set_mfa(enabled)
    print(f"## TOTPをMFAとして有効にする: {enabled}")
    for label, extra in (("no target", {}), ("target level 1", {"TARGET_ACR_VALUES": "urn:cognito:loa:1"})):
        res = start(**password, **extra)
        print(f"{label}: {'tokens' if 'AuthenticationResult' in res else res['ChallengeName']}")
set_mfa(False)
