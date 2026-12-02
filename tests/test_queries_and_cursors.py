"""Tests for UC row filters, column PII masks, SQL injection rejection, and signed cursor pagination."""

from __future__ import annotations

import time

from fastapi.testclient import TestClient
from platform_core.redis_client import InMemoryRedisClient

from src.config import Settings
from src.cursors import CursorPayload, compute_query_fingerprint, encode_cursor
from src.main import create_app


def test_row_filters_column_masks_and_revoked_grants(client: TestClient) -> None:
    # 1. Finance analyst sees only department='finance' and masked customer_email
    r_fin = client.post(
        "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={"columns": ["transaction_id", "department", "customer_email"], "page_size": 10},
    )
    assert r_fin.status_code == 200
    body = r_fin.json()
    assert body["row_count"] == 10
    assert all(row["department"] == "finance" for row in body["rows"])
    assert all("***@" in row["customer_email"] for row in body["rows"])
    assert body["masked_columns"] == ["customer_email"]

    # 2. Confidential customer_accounts masks both ssn and email
    r_cust = client.post(
        "/api/v1/tables/prod_catalog/finance/customer_accounts/query",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={"columns": ["customer_id", "department", "email", "ssn"], "page_size": 5},
    )
    assert r_cust.status_code == 200
    cust_rows = r_cust.json()["rows"]
    assert all(row["department"] == "finance" for row in cust_rows)
    assert all(row["ssn"].startswith("***-**-") for row in cust_rows)
    assert all("***@" in row["email"] for row in cust_rows)

    # 3. Research scientist has no grant on finance table -> 403, but succeeds on clinical_trials (NA/EU only)
    r_res_denied = client.post(
        "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
        headers={"Authorization": "Bearer mock-human-research"},
        json={"columns": ["transaction_id"], "page_size": 5},
    )
    assert r_res_denied.status_code == 403

    r_res_ok = client.post(
        "/api/v1/tables/prod_catalog/research/clinical_trials/query",
        headers={"Authorization": "Bearer mock-human-research"},
        json={"columns": ["trial_id", "region", "lead_email"], "page_size": 50},
    )
    assert r_res_ok.status_code == 200
    assert all(row["region"] in {"NA", "EU"} for row in r_res_ok.json()["rows"])
    assert all("***@" in row["lead_email"] for row in r_res_ok.json()["rows"])

    # 4. Denied human caller -> 403
    assert (
        client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-denied"},
            json={"columns": ["transaction_id"], "page_size": 5},
        ).status_code
        == 403
    )

    # 5. Dynamic grant revocation immediately blocks subsequent query
    r_revoke = client.put(
        "/api/v1/admin/grants",
        headers={"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"},
        json={
            "principal": "finance_analysts",
            "dataset_id": "prod_catalog.finance.gl_transactions",
            "status": "revoked",
        },
    )
    assert r_revoke.status_code == 200

    r_after = client.post(
        "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={"columns": ["transaction_id"], "page_size": 5},
    )
    assert r_after.status_code == 403


def test_inaccessible_unapproved_and_disallowed_columns(client: TestClient) -> None:
    # Pending table -> 403
    assert (
        client.post(
            "/api/v1/tables/prod_catalog/staging/pending_metrics/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["metric_id"], "page_size": 5},
        ).status_code
        == 403
    )

    # Non-existent table -> 403
    assert (
        client.post(
            "/api/v1/tables/prod_catalog/finance/does_not_exist/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["id"], "page_size": 5},
        ).status_code
        == 403
    )

    # Disallowed column -> 403
    assert (
        client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id", "secret_column"], "page_size": 5},
        ).status_code
        == 403
    )


def test_filter_operators_and_sql_injection_rejection(client: TestClient) -> None:
    # All typed filter operators execute safely
    r_filt = client.post(
        "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={
            "columns": ["transaction_id", "region", "amount", "account_id"],
            "filters": [
                {"column": "region", "op": "in", "value": ["NA", "EU"]},
                {"column": "amount", "op": "gte", "value": 200.0},
                {"column": "account_id", "op": "contains", "value": "ACC-"},
            ],
            "page_size": 20,
        },
    )
    assert r_filt.status_code == 200
    rows = r_filt.json()["rows"]
    assert len(rows) > 0
    assert all(r["region"] in {"NA", "EU"} and r["amount"] >= 200.0 for r in rows)

    # SQL injection in path / projection / filter column rejected with 400/422
    assert (
        client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions;DROP TABLE users/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id"], "page_size": 5},
        ).status_code
        in {400, 403, 422}
    )

    assert (
        client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={"columns": ["transaction_id FROM dual --"], "page_size": 5},
        ).status_code
        in {400, 403, 422}
    )

    assert (
        client.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={
                "columns": ["transaction_id"],
                "filters": [{"column": "region = 'NA' OR 1=1 --", "op": "eq", "value": "NA"}],
                "page_size": 5,
            },
        ).status_code
        in {400, 422}
    )

    # SQL injection payload in filter value is strictly parameterized (returns 0 rows, never executes SQL)
    r_val_sqli = client.post(
        "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
        headers={"Authorization": "Bearer mock-human-finance"},
        json={
            "columns": ["transaction_id"],
            "filters": [{"column": "region", "op": "eq", "value": "NA' OR '1'='1'; DROP TABLE gl_transactions; --"}],
            "page_size": 5,
        },
    )
    assert r_val_sqli.status_code == 200
    assert r_val_sqli.json()["row_count"] == 0


def test_signed_cursor_tampering_expiry_ownership_and_cross_replica(
    dev_settings: Settings,
    redis_client: InMemoryRedisClient,
) -> None:
    app_a = create_app(settings=dev_settings, redis_client=redis_client)
    app_b = create_app(settings=dev_settings, redis_client=redis_client)

    query_body = {
        "columns": ["transaction_id", "department", "amount"],
        "filters": [{"column": "region", "op": "eq", "value": "NA"}],
        "page_size": 5,
    }

    with TestClient(app_a) as client_a, TestClient(app_b) as client_b:
        # Page 1 on Replica A
        r1 = client_a.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json=query_body,
        )
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["has_more"] is True
        cursor = b1["next_cursor"]
        assert cursor

        # Page 2 on Replica B (cross-replica shared store + shared HMAC secret)
        r2 = client_b.post(
            "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
            headers={"Authorization": "Bearer mock-human-finance"},
            json={**query_body, "cursor": cursor},
        )
        assert r2.status_code == 200
        b2 = r2.json()
        ids1 = {r["transaction_id"] for r in b1["rows"]}
        ids2 = {r["transaction_id"] for r in b2["rows"]}
        assert ids1.isdisjoint(ids2)

        # Tampered cursor -> 400
        tampered = cursor[:-4] + ("AAAA" if not cursor.endswith("AAAA") else "BBBB")
        assert (
            client_b.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers={"Authorization": "Bearer mock-human-finance"},
                json={**query_body, "cursor": tampered},
            ).status_code
            == 400
        )

        # Cursor replay by another caller -> 403
        assert (
            client_b.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers={"Authorization": "Bearer mock-admin"},
                json={**query_body, "cursor": cursor},
            ).status_code
            == 403
        )

        # Query fingerprint mismatch -> 400
        assert (
            client_b.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers={"Authorization": "Bearer mock-human-finance"},
                json={**query_body, "page_size": 10, "cursor": cursor},
            ).status_code
            == 400
        )

        # Expired cursor -> 400
        fp = compute_query_fingerprint(
            "prod_catalog.finance.gl_transactions",
            ["transaction_id", "department", "amount"],
            [{"column": "region", "op": "eq", "value": "NA"}],
            5,
        )
        expired_cursor = encode_cursor(
            CursorPayload(
                caller_oid="oid-human-finance",
                table_full_name="prod_catalog.finance.gl_transactions",
                query_fingerprint=fp,
                snapshot_id="snap-old",
                offset=5,
                expires_at=int(time.time()) - 10,
            ),
            dev_settings.cursor_signing_secret,
        )
        assert (
            client_b.post(
                "/api/v1/tables/prod_catalog/finance/gl_transactions/query",
                headers={"Authorization": "Bearer mock-human-finance"},
                json={**query_body, "cursor": expired_cursor},
            ).status_code
            == 400
        )
