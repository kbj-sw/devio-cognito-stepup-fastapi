import os
import time
from functools import lru_cache
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

REGION = os.environ.get("AWS_REGION", "ap-northeast-1")
USER_POOL_ID = os.environ.get("USER_POOL_ID", "")
CLIENT_ID = os.environ.get("CLIENT_ID", "")
ISSUER = f"https://cognito-idp.{REGION}.amazonaws.com/{USER_POOL_ID}"

# 弱い順。独自のURIを設定したユーザープールでは、ここも合わせて変える
ACR_LEVELS = [f"urn:cognito:loa:{n}" for n in range(1, 5)]

bearer = HTTPBearer()


@lru_cache
def jwks_client() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"{ISSUER}/.well-known/jwks.json")


def get_signing_key(token: str):
    return jwks_client().get_signing_key_from_jwt(token).key


def get_claims(credentials: Annotated[HTTPAuthorizationCredentials, Depends(bearer)]) -> dict:
    token = credentials.credentials
    try:
        claims = jwt.decode(
            token,
            get_signing_key(token),
            algorithms=["RS256"],
            issuer=ISSUER,
            options={"require": ["exp", "auth_time"]},
        )
    except jwt.PyJWTError as e:
        raise HTTPException(401, "invalid token", {"WWW-Authenticate": 'Bearer error="invalid_token"'}) from e
    # 今回のアクセストークンにはaudが無いので、client_idとtoken_useを確認する
    if claims.get("token_use") != "access" or claims.get("client_id") != CLIENT_ID:
        raise HTTPException(401, "invalid token", {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    return claims


def require_level(level: int, max_age: int | None = None):
    """認証レベルがlevel以上で、認証からmax_age秒以内であることを求める"""
    required = ACR_LEVELS[level - 1]

    def check(claims: Annotated[dict, Depends(get_claims)]) -> dict:
        acr = claims.get("acr")
        weak = acr not in ACR_LEVELS or ACR_LEVELS.index(acr) < level - 1
        old = max_age is not None and time.time() - claims.get("auth_time", 0) > max_age
        if weak or old:
            challenge = f'Bearer error="insufficient_user_authentication", acr_values="{required}"'
            if max_age is not None:
                challenge += f', max_age="{max_age}"'
            raise HTTPException(401, "step-up required", {"WWW-Authenticate": challenge})
        return claims

    return check
