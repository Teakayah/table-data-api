from fastapi.testclient import TestClient

from src.main import create_app


DATASET = "prod_catalog.finance.gl_transactions"
QUERY = "/api/v1/tables/prod_catalog/finance/gl_transactions/query"
EVIDENCE = f"/api/v1/admin/datasets/{DATASET}/onboarding-evidence"
STEWARD = {"Authorization": "Bearer mock-api-steward", "X-Target-Environment": "development"}


def test_onboarding_evidence_confirms_identity_projection_denial_and_policy_revision(dev_settings, redis_client):
    with TestClient(create_app(settings=dev_settings, redis_client=redis_client)) as client:
        def query(token, correlation_id, columns):
            return client.post(QUERY, headers={"Authorization": f"Bearer {token}", "X-Correlation-ID": correlation_id},
                               json={"columns": columns, "page_size": 1})

        def evidence(correlation_id, oid, expected, **identity):
            return client.get(EVIDENCE, headers=STEWARD, params={
                "correlation_id": correlation_id, "caller_oid": oid, "expected": expected,
                "after": "2020-01-01T00:00:00Z", **identity,
            })

        columns = ["transaction_id", "amount"]
        assert query("mock-human-finance", "onboard-happy", columns).status_code == 200
        assert query("mock-workload-etl", "onboard-workload", columns).status_code == 200
        assert query("mock-human-denied", "onboard-denied", columns).status_code == 403
        assert query("mock-human-finance", "onboard-invalid-column", ["unpublished"]).status_code == 403

        allowed = evidence("onboard-happy", "oid-human-finance", "allowed", group_id="finance_analysts", columns=columns)
        assert allowed.json()["verified"] is True, allowed.json()
        assert "rows" not in allowed.json()
        workload = evidence("onboard-workload", "oid-workload-etl", "allowed", app_id="app-etl-001", columns=columns)
        assert workload.json()["verified"] is True
        assert evidence("onboard-workload", "oid-workload-etl", "allowed", app_id="different-app", columns=columns).json()["status"] == "identity_mismatch"
        assert evidence("onboard-happy", "oid-human-finance", "allowed", group_id="finance_analysts", columns=["amount"]).json()["status"] == "projection_mismatch"
        assert evidence("onboard-happy", "oid-human-denied", "denied").json()["status"] == "not_found"

        denied = evidence("onboard-denied", "oid-human-denied", "denied").json()
        assert denied["verified"] is True
        assert denied["stage"] == "dataset_access"
        assert denied["http_status"] == 403
        assert denied["policy_updated_at"] == allowed.json()["policy_updated_at"]
        assert evidence("onboard-invalid-column", "oid-human-finance", "denied").json()["status"] != "verified"
        assert client.get(EVIDENCE, headers={"Authorization": "Bearer mock-human-finance"}, params={
            "correlation_id": "onboard-happy", "caller_oid": "oid-human-finance", "expected": "denied",
            "after": "2020-01-01T00:00:00Z",
        }).status_code == 403

        updated = client.put(f"/api/v1/admin/datasets/{DATASET}", headers={**STEWARD, "Idempotency-Key": "refresh-policy"},
                             json={"max_page_size": 25})
        assert updated.status_code == 200
        assert evidence("onboard-denied", "oid-human-denied", "denied").json()["status"] == "outdated"
