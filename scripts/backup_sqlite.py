from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Sequence

EXPECTED_SCHEMA = {
    "users": {
        "id",
        "name",
        "email",
        "password_hash",
        "preferred_language",
        "created_at",
        "updated_at",
    },
    "quiz_attempts": {
        "id",
        "learner_id",
        "category",
        "score",
        "total",
        "percentage",
        "created_at",
        "user_id",
    },
    "learning_progress": {
        "learner_id",
        "category",
        "article_viewed",
        "quiz_attempts",
        "best_percentage",
        "latest_percentage",
        "updated_at",
        "user_id",
    },
    "scan_history": {
        "id",
        "category",
        "scan_type",
        "risk_level",
        "risk_group",
        "result_summary",
        "report_json",
        "created_at",
        "user_id",
    },
}


class BackupError(Exception):
    """Raised when a database copy cannot be safely completed."""


def _validated_paths(
    source: str | Path,
    destination: str | Path,
) -> tuple[Path, Path]:
    try:
        source_path = Path(source).expanduser().resolve(strict=True)
        destination_path = Path(destination).expanduser().resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as error:
        raise BackupError("The source or destination path is invalid.") from error

    if source_path == destination_path:
        raise BackupError("Source and destination must be different paths.")
    if not source_path.is_file():
        raise BackupError("The source must be an existing database file.")
    if destination_path.exists():
        raise BackupError("The destination already exists; choose a new path.")
    if not destination_path.parent.is_dir():
        raise BackupError("The destination directory must already exist.")
    return source_path, destination_path


def _verify_database(connection: sqlite3.Connection) -> None:
    integrity = connection.execute("PRAGMA integrity_check").fetchall()
    if len(integrity) != 1 or integrity[0][0] != "ok":
        raise BackupError("Database integrity verification failed.")

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    if not set(EXPECTED_SCHEMA).issubset(tables):
        raise BackupError("The database is missing required CyberAware tables.")

    for table, expected_columns in EXPECTED_SCHEMA.items():
        columns = {
            row[1]
            for row in connection.execute(f'PRAGMA table_info("{table}")')
        }
        if not expected_columns.issubset(columns):
            raise BackupError("The database schema is incomplete.")


def _copy_database(
    source: str | Path,
    destination: str | Path,
) -> Path:
    source_path, destination_path = _validated_paths(source, destination)
    temporary_path: Path | None = None

    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".cyberaware-backup-",
            suffix=".tmp",
            dir=destination_path.parent,
        )
        temporary_path = Path(temporary_name)
        os.close(descriptor)

        source_uri = f"{source_path.as_uri()}?mode=ro"
        source_connection = sqlite3.connect(source_uri, uri=True, timeout=5)
        try:
            backup_connection = sqlite3.connect(temporary_path, timeout=5)
            try:
                source_connection.backup(backup_connection)
                backup_connection.commit()
                _verify_database(backup_connection)
            finally:
                backup_connection.close()
        finally:
            source_connection.close()

        try:
            os.link(temporary_path, destination_path)
        except FileExistsError as error:
            raise BackupError(
                "The destination already exists; choose a new path."
            ) from error
        except OSError as error:
            raise BackupError(
                "The verified database could not be safely published."
            ) from error
        return destination_path
    except BackupError:
        raise
    except (OSError, sqlite3.Error) as error:
        raise BackupError(
            "The database copy failed before a verified destination was published."
        ) from error
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as error:
                raise BackupError(
                    "Temporary backup cleanup failed; inspect the destination directory."
                ) from error


def backup_database(
    source: str | Path,
    destination: str | Path,
) -> Path:
    """Create and verify a new backup without replacing an existing file."""
    return _copy_database(source, destination)


def restore_database(
    backup: str | Path,
    destination: str | Path,
) -> Path:
    """Restore a verified backup to a new path without replacing existing data."""
    return _copy_database(backup, destination)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create or restore a verified SQLite database copy."
    )
    subparsers = parser.add_subparsers(dest="operation", required=True)
    for operation in ("backup", "restore"):
        command = subparsers.add_parser(operation)
        command.add_argument("source", type=Path)
        command.add_argument("destination", type=Path)
    arguments = parser.parse_args(argv)

    operation = (
        backup_database
        if arguments.operation == "backup"
        else restore_database
    )
    try:
        result = operation(arguments.source, arguments.destination)
    except BackupError as error:
        print(f"Database {arguments.operation} failed: {error}", file=sys.stderr)
        return 1

    print(f"Verified database {arguments.operation} created: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
