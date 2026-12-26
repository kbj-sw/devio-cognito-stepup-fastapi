import time

import auth
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from main import app

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
BODY = {"to": "Sato", "amount": 1000}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(auth, "CLIENT_ID", "test-client")
    monkeypatch.setattr(auth, "get_signing_key", lambda token: KEY.public_key())
    return TestClient(app)


def headers(key=KEY, **override):
    now = int(time.time())
    claims = {
        "iss": auth.ISSUER,
        "client_id": "test-client",
        "token_use": "access",
        "auth_time": now,
        "exp": now + 3600,
        "acr": "urn:cognito:loa:1",
        "amr": ["pwd"],
    } | override
    return {"Authorization": f"Bearer {jwt.encode(claims, key, algorithm='RS256')}"}


@pytest.mark.parametrize(("level", "status"), [(1, 401), (2, 401), (3, 401), (4, 200)])
def test_transfer_requires_level4(client, level, status):
    res = client.post("/transfers", json=BODY, headers=headers(acr=f"urn:cognito:loa:{level}"))
    assert res.status_code == status


def test_password_only_can_list(client):
    assert client.get("/transactions", headers=headers()).status_code == 200


def test_challenge_tells_required_level(client):
    res = client.post("/transfers", json=BODY, headers=headers())
    assert 'acr_values="urn:cognito:loa:4"' in res.headers["WWW-Authenticate"]


def test_old_authentication_is_rejected(client):
    old = headers(acr="urn:cognito:loa:4", auth_time=int(time.time()) - 301)
    assert client.post("/transfers", json=BODY, headers=old).status_code == 401


@pytest.mark.parametrize(
    "override",
    [{"token_use": "id"}, {"client_id": "other"}, {"acr": "unknown"}, {"exp": 1}],
    ids=["id_token", "other_client", "unknown_acr", "expired"],
)
def test_invalid_token_is_rejected(client, override):
    assert client.get("/transactions", headers=headers(**override)).status_code == 401


def test_other_key_is_rejected(client):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert client.get("/transactions", headers=headers(key=other)).status_code == 401
