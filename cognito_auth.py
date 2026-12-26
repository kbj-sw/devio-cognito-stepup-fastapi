import time

import boto3
import pyotp
from botocore import UNSIGNED
from botocore.config import Config

# InitiateAuthとRespondToAuthChallengeはAWSの認証情報なしで呼べる
idp = boto3.client("cognito-idp", region_name="ap-northeast-1", config=Config(signature_version=UNSIGNED))


class CognitoAuth:
    def __init__(self, client_id: str, username: str, password: str, totp_secret: str):
        self.client_id = client_id
        self.username = username
        self.password = password
        self.totp = pyotp.TOTP(totp_secret)
        self.used_code = None

    def _code(self) -> str:
        # 同じコードは2回使えないので、次のコードになるまで待つ
        while (code := self.totp.now()) == self.used_code:
            time.sleep(1)
        self.used_code = code
        return code

    def sign_in(self, target=None, access_token=None, max_age=None) -> tuple[dict, list[str]]:
        params = {"USERNAME": self.username}
        if target:
            params["TARGET_ACR_VALUES"] = target
        if max_age is not None:
            params["MAX_AGE"] = str(max_age)
        if access_token:
            params["ACCESS_TOKEN"] = access_token
        else:
            params |= {"PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": self.password}
        res = idp.initiate_auth(ClientId=self.client_id, AuthFlow="USER_AUTH", AuthParameters=params)

        challenges = []
        while name := res.get("ChallengeName"):
            available = res.get("AvailableChallenges", [])
            challenges.append(f"{name}{available}" if available else name)
            answers = {"USERNAME": self.username}
            if name == "SOFTWARE_TOKEN_MFA":
                answers["SOFTWARE_TOKEN_MFA_CODE"] = self._code()
            elif name == "PASSWORD":
                answers["PASSWORD"] = self.password
            elif name == "SELECT_CHALLENGE" and "SOFTWARE_TOKEN_MFA" in available:
                answers |= {"ANSWER": "SOFTWARE_TOKEN_MFA", "SOFTWARE_TOKEN_MFA_CODE": self._code()}
            elif name == "SELECT_CHALLENGE" and "PASSWORD" in available:
                answers |= {"ANSWER": "PASSWORD", "PASSWORD": self.password}
            else:
                raise RuntimeError(f"unexpected challenge: {challenges[-1]}")
            res = idp.respond_to_auth_challenge(
                ClientId=self.client_id, ChallengeName=name, Session=res["Session"], ChallengeResponses=answers
            )
        return res["AuthenticationResult"], challenges
