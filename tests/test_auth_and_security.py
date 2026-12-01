"""Tests for fail-closed config, RS256 JWKS rotation, MFA, OBO exchange, and workload identity."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from jose import jwt

from src.auth import CallerIdentity, EntraOBOAdapter, JWKSClient
from src.config import DEV_DEFAULT_CURSOR_SECRET, Settings
from src.main import create_app
from src.warehouse import DatabricksStatementExecutor


def _b64uint(val: int) -> str:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _generate_rsa_jwk(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_numbers = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64uint(pub_numbers.n),
        "e": _b64uint(pub_numbers.e),
    }
    return priv, jwk


def _sign_jwt(priv: rsa.RSAPrivateKey, kid: str, claims: dict[str, Any]) -> str:
    # Serialize private key via cryptography PEM for python-jose
    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat

    pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("utf-8")
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid})


def test_fail_closed_startup_validation() -> None:
    with pytest.raises(RuntimeError, match="TENANT_ID"):
        Settings(environment="production", enable_mock_auth=False).validate_startup()

    with pytest.raises(RuntimeError, match="API_AUDIENCE"):
        Settings(
            environment="production",
            enable_mock_auth=False,
            tenant_id="11111111-1111-1111-1111-111111111111",
        ).validate_startup()

    with pytest.raises(RuntimeError, match="CURSOR_SIGNING_SECRET"):
        Settings(
            environment="staging",
            enable_mock_auth=False,
            tenant_id="11111111-1111-1111-1111-111111111111",
            api_audience="api://table-data-api",
            cursor_signing_secret=DEV_DEFAULT_CURSOR_SECRET,
        ).validate_startup()

    with pytest.raises(RuntimeError, match="ENABLE_MOCK_AUTH=true is forbidden"):
        Settings(
            environment="production",
            enable_mock_auth=True,
            tenant_id="11111111-1111-1111-1111-111111111111",
            api_audience="api://table-data-api",
            cursor_signing_secret="strong-secret",
        ).validate_startup()

    with pytest.raises(RuntimeError, match="Wildcard CORS"):
        Settings(
            environment="production",
            enable_mock_auth=False,
            tenant_id="11111111-1111-1111-1111-111111111111",
            api_audience="api://table-data-api",
            cursor_signing_secret="strong-secret",
            allowed_origins=["*"],
        ).validate_startup()


def test_rs256_jwks_kid_miss_refresh_and_claim_validation(tmp_db_and_exports: tuple[str, str]) -> None:
    db_path, export_dir = tmp_db_and_exports
    tenant_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    audience = "api://table-data-api"

    priv1, jwk1 = _generate_rsa_jwk("kid-1")
    priv2, jwk2 = _generate_rsa_jwk("kid-2")
    jwks_state = {"keys": [jwk1], "calls": 0}

    def jwks_handler(request: httpx.Request) -> httpx.Response:
        jwks_state["calls"] += 1
        return httpx.Response(200, json={"keys": jwks_state["keys"]})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(jwks_handler))
    jwks_client = JWKSClient(f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys", http_client=mock_http)

    settings = Settings(
        environment="production",
        enable_mock_auth=False,
        tenant_id=tenant_id,
        api_audience=audience,
        require_mfa_amr=True,
        state_db_path=db_path,
        export_dir=export_dir,
        cursor_signing_secret="prod-high-entropy-secret-987654321",
    )
    app = create_app(settings=settings, jwks_client=jwks_client)

    now = int(time.time())
    base_claims = {
        "iss": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
        "aud": audience,
        "tid": tenant_id,
        "oid": "oid-real-user",
        "sub": "sub-real-user",
        "preferred_username": "analyst@contoso.com",
        "uc_principal": "finance_analysts",
        "scp": "TableData.Read",
        "amr": ["mfa"],
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 600,
    }

    with TestClient(app) as prod_client:
        # 1. Mock tokens MUST be rejected in production
        r_mock = prod_client.get("/api/v1/tables", headers={"Authorization": "Bearer mock-human-finance"})
        assert r_mock.status_code == 401

        # 2. Valid token signed by kid-1
        tok1 = _sign_jwt(priv1, "kid-1", base_claims)
        r_ok = prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {tok1}"})
        assert r_ok.status_code == 200
        assert jwks_state["calls"] == 1

        # 3. Rotate JWKS to include kid-2; kid-miss triggers automatic JWKS refresh
        jwks_state["keys"] = [jwk1, jwk2]
        tok2 = _sign_jwt(priv2, "kid-2", base_claims)
        r_rot = prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {tok2}"})
        assert r_rot.status_code == 200
        assert jwks_state["calls"] == 2

        # 4. Wrong tenant (tid) -> 401
        bad_tid = _sign_jwt(priv2, "kid-2", {**base_claims, "tid": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"})
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {bad_tid}"}).status_code == 401

        # 5. Wrong issuer (iss) -> 401
        bad_iss = _sign_jwt(priv2, "kid-2", {**base_claims, "iss": "https://evil.example.com/v2.0"})
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {bad_iss}"}).status_code == 401

        # 6. Wrong audience (aud) -> 401
        bad_aud = _sign_jwt(priv2, "kid-2", {**base_claims, "aud": "api://other-api"})
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {bad_aud}"}).status_code == 401

        # 7. Expired token -> 401
        expired = _sign_jwt(priv2, "kid-2", {**base_claims, "exp": now - 60, "nbf": now - 120})
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

        # 8. Missing TableData.Read scope -> 403
        no_scope = _sign_jwt(priv2, "kid-2", {**base_claims, "scp": "User.Read"})
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {no_scope}"}).status_code == 403

        # 9. Missing MFA amr when REQUIRE_MFA_AMR=true -> 403
        no_mfa = _sign_jwt(priv2, "kid-2", {**base_claims, "amr": ["pwd"]})
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {no_mfa}"}).status_code == 403

        # 10. Unmapped managed identity (valid TableData.Workload.Read role, unknown azp) -> 403
        unmapped_mi = _sign_jwt(
            priv2,
            "kid-2",
            {
                "iss": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                "aud": audience,
                "tid": tenant_id,
                "oid": "oid-unknown-mi",
                "sub": "oid-unknown-mi",
                "azp": "app-not-registered",
                "idtyp": "app",
                "roles": ["TableData.Workload.Read"],
                "iat": now - 10,
                "nbf": now - 10,
                "exp": now + 600,
            },
        )
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {unmapped_mi}"}).status_code == 403

        # 11. Managed identity without TableData.Workload.Read role -> 403
        no_role_mi = _sign_jwt(
            priv2,
            "kid-2",
            {
                "iss": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                "aud": audience,
                "tid": tenant_id,
                "oid": "oid-workload-etl",
                "sub": "oid-workload-etl",
                "azp": "app-etl-001",
                "idtyp": "app",
                "roles": [],
                "iat": now - 10,
                "nbf": now - 10,
                "exp": now + 600,
            },
        )
        assert prod_client.get("/api/v1/tables", headers={"Authorization": f"Bearer {no_role_mi}"}).status_code == 403


def test_mfa_enforcement_in_dev_mode(tmp_db_and_exports: tuple[str, str]) -> None:
    db_path, export_dir = tmp_db_and_exports
    settings = Settings(
        environment="development",
        enable_mock_auth=True,
        require_mfa_amr=True,
        state_db_path=db_path,
        export_dir=export_dir,
    )
    app = create_app(settings=settings)
    with TestClient(app) as c:
        r_no_mfa = c.get("/api/v1/tables", headers={"Authorization": "Bearer mock-human-no-mfa"})
        assert r_no_mfa.status_code == 403
        r_mfa = c.get("/api/v1/tables", headers={"Authorization": "Bearer mock-human-finance"})
        assert r_mfa.status_code == 200


def test_entra_obo_exchange_and_databricks_statement_executor(tmp_db_and_exports: tuple[str, str]) -> None:
    async def _run() -> None:
        db_path, export_dir = tmp_db_and_exports
        captured: dict[str, Any] = {}

        def entra_handler(request: httpx.Request) -> httpx.Response:
            body = request.content.decode("utf-8")
            captured["obo_body"] = body
            if "fail-token" in body:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"access_token": "dbx-scoped-obo-token-xyz", "expires_in": 300})

        def dbx_handler(request: httpx.Request) -> httpx.Response:
            captured["dbx_auth"] = request.headers.get("Authorization")
            captured["dbx_payload"] = request.content.decode("utf-8")
            return httpx.Response(
                200,
                json={
                    "statement_id": "stmt-abc-123",
                    "status": {"state": "SUCCEEDED"},
                    "manifest": {"schema": {"columns": [{"name": "transaction_id"}, {"name": "amount"}]}},
                    "result": {"data_array": [["TXN-1", 100.5]]},
                },
            )

        settings = Settings(
            environment="development",
            enable_mock_auth=True,
            tenant_id="11111111-1111-1111-1111-111111111111",
            api_audience="api://table-data-api",
            client_id="client-id-123",
            client_secret="client-secret-123",
            warehouse_backend="databricks",
            databricks_host="https://adb-12345.azuredatabricks.net",
            databricks_warehouse_id="wh-001",
            state_db_path=db_path,
            export_dir=export_dir,
        )

        obo = EntraOBOAdapter(settings, http_client=httpx.AsyncClient(transport=httpx.MockTransport(entra_handler)))
        caller = CallerIdentity(
            caller_type="human",
            oid="oid-1",
            sub="sub-1",
            email="user@contoso.com",
            name="User",
            tenant_id=settings.tenant_id,
            scopes=("TableData.Read",),
            amr=("mfa",),
            is_mock=False,
            raw_token="incoming-user-jwt",
        )
        scoped = await obo.exchange_for_databricks(caller)
        assert scoped == "dbx-scoped-obo-token-xyz"
        assert "requested_token_use=on_behalf_of" in captured["obo_body"]
        assert "2ff814a6-3304-4ab8-85cb-cd0e6f879c1d" in captured["obo_body"]

        executor = DatabricksStatementExecutor(
            settings,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(dbx_handler)),
        )
        res = await executor.execute_query(
            caller=caller,
            scoped_token=scoped,
            catalog="prod_catalog",
            schema="finance",
            table="gl_transactions",
            columns=["transaction_id", "amount"],
            filters=[],
            offset=0,
            limit=10,
            timeout_seconds=10,
        )
        assert captured["dbx_auth"] == "Bearer dbx-scoped-obo-token-xyz"
        assert res.rows == [{"transaction_id": "TXN-1", "amount": 100.5}]

        # Failure in OBO exchange fails closed with 403
        bad_caller = CallerIdentity(
            caller_type="human",
            oid="oid-2",
            sub="sub-2",
            email="bad@contoso.com",
            name="Bad",
            tenant_id=settings.tenant_id,
            raw_token="fail-token",
        )
        from fastapi import HTTPException

        with pytest.raises(HTTPException) as exc_info:
            await obo.exchange_for_databricks(bad_caller)
        assert exc_info.value.status_code == 403

    asyncio.run(_run())


def test_workload_identity_allowed_vs_unmapped_and_disallowed_table(client: TestClient) -> None:
    # Unmapped workload -> 403
    r_unmapped = client.get("/api/v1/tables", headers={"Authorization": "Bearer mock-workload-unmapped"})
    assert r_unmapped.status_code == 403

    # Mapped workload -> sees only its allowed_datasets
    r_list = client.get("/api/v1/tables", headers={"Authorization": "Bearer mock-workload-etl"})
    assert r_list.status_code == 200
    ids = {d["dataset_id"] for d in r_list.json()}
    assert ids == {"prod_catalog.finance.gl_transactions", "prod_catalog.research.clinical_trials"}

    # Allowed dataset query succeeds with UC principal row filters (region=NA)
    r_ok = client.post(
        "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
        headers={"Authorization": "Bearer mock-workload-etl"},
        json={"columns": ["transaction_id", "region", "customer_email"], "page_size": 5},
    )
    assert r_ok.status_code == 200
    assert all(row["region"] == "NA" for row in r_ok.json()["rows"])
    assert all("***@" in row["customer_email"] for row in r_ok.json()["rows"])

    # Disallowed dataset -> 403
    r_denied = client.post(
        "/api/v1/tables/prod_catalog/finance/customer_accounts/query",
        headers={"Authorization": "Bearer mock-workload-etl"},
        json={"columns": ["customer_id"], "page_size": 5},
    )
    assert r_denied.status_code == 403
