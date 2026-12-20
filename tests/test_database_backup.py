from __future__ import annotations

import errno
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import backup_sqlite
from scripts.backup_sqlite import (
    BackupError,
    backup_database,
    restore_database,
)


_TEST_SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    preferred_language TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE quiz_attempts (
    id INTEGER PRIMARY KEY,
    learner_id TEXT NOT NULL,
    category TEXT NOT NULL,
    score INTEGER NOT NULL,
    total INTEGER NOT NULL,
    percentage INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    user_id INTEGER
);
CREATE TABLE learning_progress (
    learner_id TEXT NOT NULL,
    category TEXT NOT NULL,
    article_viewed INTEGER NOT NULL,
    quiz_attempts INTEGER NOT NULL,
    best_percentage INTEGER,
    latest_percentage INTEGER,
    updated_at TEXT NOT NULL,
    user_id INTEGER
);
CREATE TABLE scan_history (
    id INTEGER PRIMARY KEY,
    category TEXT NOT NULL,
    scan_type TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_group TEXT NOT NULL,
    result_summary TEXT NOT NULL,
    report_json TEXT,
    created_at TEXT NOT NULL,
    user_id INTEGER
);
"""


class SqliteBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.source = self.root / "source.sqlite3"
        self.backup = self.root / "backups" / "synthetic-backup.sqlite3"
        self.backup.parent.mkdir()
        self._create_database(self.source)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    @staticmethod
    def _create_database(path: Path) -> None:
        connection = sqlite3.connect(path)
        try:
            with connection:
                connection.executescript(_TEST_SCHEMA)
                connection.execute(
                    """
                    INSERT INTO users
                        (id, name, email, password_hash, preferred_language, created_at, updated_at)
                    VALUES (1, 'Synthetic User', 'backup-user@example.test',
                            'synthetic-hash', 'en', '2026-01-01', '2026-01-01')
                    """
                )
                connection.execute(
                    """
                    INSERT INTO scan_history
                        (id, category, scan_type, risk_level, risk_group,
                         result_summary, report_json, created_at, user_id)
                    VALUES (1, 'phishing', 'url', 'low', 'safe',
                            'Synthetic report', '{}', '2026-01-01', 1)
                    """
                )
        finally:
            connection.close()

    @staticmethod
    def _integrity_and_counts(path: Path) -> tuple[str, int, int]:
        connection = sqlite3.connect(path)
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            user_count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            scan_count = connection.execute(
                "SELECT COUNT(*) FROM scan_history"
            ).fetchone()[0]
            return integrity, user_count, scan_count
        finally:
            connection.close()

    def test_backup_is_verified_and_restores_to_a_new_database(self) -> None:
        created = backup_database(self.source, self.backup)

        self.assertEqual(created, self.backup.resolve())
        self.assertEqual(self._integrity_and_counts(self.backup), ("ok", 1, 1))

        restored = self.root / "restored.sqlite3"
        restore_database(self.backup, restored)
        self.assertEqual(self._integrity_and_counts(restored), ("ok", 1, 1))

    def test_identical_source_and_destination_are_rejected(self) -> None:
        with self.assertRaisesRegex(BackupError, "different paths"):
            backup_database(self.source, self.source)

    def test_existing_destination_is_not_overwritten(self) -> None:
        self.backup.write_bytes(b"existing destination")

        with self.assertRaisesRegex(BackupError, "already exists"):
            backup_database(self.source, self.backup)

        self.assertEqual(self.backup.read_bytes(), b"existing destination")

    def test_incomplete_schema_is_not_published_and_temporary_file_is_removed(self) -> None:
        invalid_source = self.root / "incomplete.sqlite3"
        connection = sqlite3.connect(invalid_source)
        try:
            connection.execute("CREATE TABLE unrelated (value TEXT)")
        finally:
            connection.close()
        destination = self.backup.parent / "invalid-backup.sqlite3"

        with self.assertRaisesRegex(BackupError, "required CyberAware tables"):
            backup_database(invalid_source, destination)

        self.assertFalse(destination.exists())
        self.assertEqual(
            list(self.backup.parent.glob(".cyberaware-backup-*.tmp")),
            [],
        )

    def test_temporary_file_is_removed_if_descriptor_close_fails(self) -> None:
        destination = self.backup.parent / "close-failure.sqlite3"
        real_close = backup_sqlite.os.close

        def close_then_fail(descriptor: int) -> None:
            real_close(descriptor)
            raise OSError(errno.EIO, "simulated descriptor close failure")

        with patch.object(
            backup_sqlite.os,
            "close",
            side_effect=close_then_fail,
        ):
            with self.assertRaisesRegex(BackupError, "copy failed"):
                backup_database(self.source, destination)

        self.assertFalse(destination.exists())
        self.assertEqual(
            list(self.backup.parent.glob(".cyberaware-backup-*.tmp")),
            [],
        )

    def test_wal_mode_source_is_backed_up_without_changing_its_mode(self) -> None:
        wal_source = self.root / "wal-source.sqlite3"
        writer = sqlite3.connect(wal_source)
        try:
            mode = writer.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")
            writer.executescript(_TEST_SCHEMA)
            writer.execute(
                """
                INSERT INTO users
                    (id, name, email, password_hash, preferred_language, created_at, updated_at)
                VALUES (1, 'WAL Synthetic', 'wal-user@example.test',
                        'synthetic-hash', 'en', '2026-01-01', '2026-01-01')
                """
            )
            writer.commit()

            wal_backup = self.backup.parent / "wal-backup.sqlite3"
            backup_database(wal_source, wal_backup)

            self.assertEqual(
                writer.execute("PRAGMA journal_mode").fetchone()[0].lower(),
                "wal",
            )
            self.assertEqual(self._integrity_and_counts(wal_backup), ("ok", 1, 0))
        finally:
            writer.close()


if __name__ == "__main__":
    unittest.main()
