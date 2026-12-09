#!/usr/bin/env python3
"""Restore the SecureWatch working database from the public demo seed."""

import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATABASE_DIR = ROOT / "database"
WORKING_DB = DATABASE_DIR / "securewatch.db"
SEED_DB = DATABASE_DIR / "securewatch-demo-seed.db"
BACKUP_DIR = ROOT / "backups"


def check_database(path):
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        foreign_key_errors = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if integrity != "ok":
            raise RuntimeError(f"Integrity check failed for {path}: {integrity}")

        if foreign_key_errors:
            raise RuntimeError(
                f"Foreign-key violations in {path}: {foreign_key_errors}"
            )
    finally:
        connection.close()


def main():
    if not SEED_DB.is_file():
        print(f"ERROR: Demo seed database not found: {SEED_DB}")
        return 1

    if not WORKING_DB.is_file():
        print(f"ERROR: Working database not found: {WORKING_DB}")
        return 1

    print("Validating demo seed...")
    check_database(SEED_DB)

    BACKUP_DIR.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = BACKUP_DIR / f"securewatch-before-reset-{timestamp}.db"

    temporary_path = DATABASE_DIR / "securewatch-reset.tmp"

    try:
        print("Backing up current working database...")
        shutil.copy2(WORKING_DB, backup_path)

        print("Restoring demo baseline...")
        shutil.copy2(SEED_DB, temporary_path)
        check_database(temporary_path)

        temporary_path.replace(WORKING_DB)

        print("\nSecureWatch demo database reset successfully.")
        print(f"Restored from: {SEED_DB.name}")
        print(f"Previous database backup: {backup_path.relative_to(ROOT)}")
        print("Database integrity: OK")
        print("Foreign-key check: OK")
        return 0

    except Exception as error:
        if temporary_path.exists():
            temporary_path.unlink()
        print(f"ERROR: Reset failed: {error}")
        print("The original working database has not been replaced.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
