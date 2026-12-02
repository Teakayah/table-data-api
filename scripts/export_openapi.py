"""Export the canonical OpenAPI v1 schema snapshot to openapi/v1.json."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

os.environ.setdefault("TABLE_DATA_API_FACTORY_ONLY", "1")

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from platform_core.redis_client import InMemoryRedisClient

from src.config import Settings
from src.main import create_app


def build_openapi_schema() -> dict:
    settings = Settings(
        environment="development",
        enable_mock_auth=True,
        tenant_id="00000000-0000-0000-0000-000000000000",
        api_audience="api://table-data-api",
        entra_pkce_client_id="00000000-0000-0000-0000-000000000001",
        snapshot_path="",
        seed_default_policies=False,
    )
    app = create_app(settings=settings, redis_client=InMemoryRedisClient())
    return app.openapi()


def main() -> None:
    out_path = ROOT / "openapi" / "v1.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    schema = build_openapi_schema()
    out_path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(schema.get('paths', {}))} paths)")


if __name__ == "__main__":
    main()
