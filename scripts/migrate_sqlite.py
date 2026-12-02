"""Import a quiesced legacy SQLite state backup into the Table Data API outbox."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from platform_core.admin import sanitize_audit_details

from src.config import Settings
from src.store import StateStore, parse_utc, utc_iso

PRIMARY_KEYS = {
    "dataset_policies": "dataset_id",
    "workload_registrations": "workload_id",
    "quota_configs": "scope",
    "export_jobs": "job_id",
    "audit_events": "event_id",
    "uc_grants": "grant_id",
}
TIMESTAMPS = {"created_at", "started_at", "completed_at", "expires_at", "updated_at"}


def load_backup(path: Path) -> dict[str, list[dict]]:
    """Read the supported legacy tables from a read-only SQLite backup."""
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("BEGIN")
        data = {}
        for table in PRIMARY_KEYS:
            # The table names come from the fixed mapping above.
            rows = [dict(row) for row in connection.execute(f'SELECT * FROM "{table}"')]  # nosec B608
            for row in rows:
                for key in TIMESTAMPS & row.keys():
                    if row[key]:
                        row[key] = utc_iso(parse_utc(row[key]))
                if table == "uc_grants":
                    row["grant_id"] = f"{row['principal']}::{row['dataset_id']}"
                elif table == "dataset_policies":
                    row["export_enabled"] = bool(row["export_enabled"])
                elif table == "audit_events":
                    row["details_json"] = json.dumps(sanitize_audit_details(json.loads(row["details_json"])))
                elif table == "export_jobs":
                    if row["status"] in {"queued", "running"}:
                        row.update(
                            status="failed", error_code="migration_interrupted",
                            error_message="Export interrupted by the storage cutover. Submit a new job.",
                        )
                    elif row["status"] == "completed":
                        row["status"] = "expired"
                    row["artifact_path"] = None
            data[table] = rows
        return data
    finally:
        connection.close()


def import_backup(data: dict[str, list[dict]], store: StateStore) -> dict[str, int]:
    """Preflight conflicts and queue each previously absent row."""
    pending = {}
    for table, pk_field in PRIMARY_KEYS.items():
        rows = data[table]
        existing = {str(row[pk_field]): row for row in store._read_durable_table(table, pk_field)}
        pending[table] = []
        for row in rows:
            previous = existing.get(str(row[pk_field]))
            if previous is None:
                pending[table].append(row)
            elif previous != row:
                raise ValueError(f"The destination already has different {table} data. Resolve the conflict before importing.")
    for table, rows in pending.items():
        for row in rows:
            store.outbox.write_upsert(table, PRIMARY_KEYS[table], row)
    return {table: len(rows) for table, rows in pending.items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path, help="Path to a SQLite backup captured with all legacy writers stopped")
    parser.add_argument("--apply", action="store_true", help="Queue the import. The default reads and reports counts only.")
    args = parser.parse_args()
    data = load_backup(args.backup)
    if not args.apply:
        print(json.dumps({table: len(rows) for table, rows in data.items()}, indent=2))
        return

    settings = Settings.from_env()
    if not settings.redis_url:
        parser.error("REDIS_URL is required to apply a migration.")
    store = StateStore(
        environment=settings.environment, redis_url=settings.redis_url,
        redis_password=settings.redis_password, redis_ca_certs=settings.redis_ca_certs,
        snapshot_path=settings.snapshot_path, seed_defaults=False,
    )
    try:
        print(json.dumps(import_backup(data, store), indent=2))
    finally:
        store.close()


if __name__ == "__main__":
    main()
