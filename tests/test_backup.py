"""Offline backup regressions use only synthetic records; no live targets."""
import os
import sqlite3
from contextlib import closing
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import backup


@unittest.skipUnless(hasattr(sqlite3.Connection, 'serialize'), 'SQLite serialization requires Python 3.11+')
class EncryptedBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / 'bughunt.sqlite3'
        self.passphrase = 'synthetic-only-backup-passphrase-2026'
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('CREATE TABLE records(value TEXT NOT NULL)')
            db.execute('INSERT INTO records VALUES (?)', ('SYNTHETIC_EVIDENCE_DO_NOT_LEAK',))

    def test_roundtrip_encrypt_and_extract_without_overwrite(self):
        encrypted = backup.create_backup(self.passphrase, self.root / 'archive.bhenc', source_db=self.db)
        self.assertTrue(encrypted.exists())
        self.assertNotIn(b'SYNTHETIC_EVIDENCE_DO_NOT_LEAK', encrypted.read_bytes())
        self.assertGreaterEqual(backup.verify_backup(encrypted, self.passphrase), 1)
        with patch.dict(os.environ, {'BUGHUNT_DATA_DIR': str(self.root)}):
            restored = backup.extract_backup(encrypted, self.passphrase, self.root / 'recovered.sqlite3')
        with closing(sqlite3.connect(restored)) as conn, conn:
            self.assertEqual(conn.execute('SELECT value FROM records').fetchone()[0],
                             'SYNTHETIC_EVIDENCE_DO_NOT_LEAK')
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(encrypted.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o600)
        with self.assertRaises(backup.BackupError):
            backup.create_backup(self.passphrase, encrypted, source_db=self.db)
        with self.assertRaises(backup.BackupError):
            backup.extract_backup(encrypted, self.passphrase, restored)

    def test_wrong_password_and_tampering(self):
        encrypted = backup.create_backup(self.passphrase, self.root / 'encrypted.bhenc', source_db=self.db)
        with self.assertRaises(backup.BackupError):
            backup.verify_backup(encrypted, 'definitely-the-wrong-password')
        raw = bytearray(encrypted.read_bytes())
        raw[-20] ^= 0xFF
        altered = self.root / 'altered.bhenc'
        altered.write_bytes(raw)
        with self.assertRaises(backup.BackupError):
            backup.verify_backup(altered, self.passphrase)
        with self.assertRaises(backup.BackupError):
            backup.extract_backup(altered, self.passphrase, self.root / 'should-not-exist.sqlite3')
        self.assertFalse((self.root / 'should-not-exist.sqlite3').exists())

    def test_strict_paths_and_no_active_database_overwrite(self):
        encrypted = backup.create_backup(self.passphrase, self.root / 'encrypted.bhenc', source_db=self.db)
        with patch.dict(os.environ, {'BUGHUNT_DATA_DIR': str(self.root)}):
            with self.assertRaises(backup.BackupError):
                backup.extract_backup(encrypted, self.passphrase, self.db)
        with self.assertRaises(backup.BackupError):
            backup.create_backup(self.passphrase, self.root / 'folder-not-created' / 'sample.bhenc', self.db)
        if os.name != 'nt':
            link = self.root / 'link.bhenc'
            link.symlink_to(encrypted)
            with self.assertRaises(backup.BackupError):
                backup.verify_backup(link, self.passphrase)
            with self.assertRaises(backup.BackupError):
                backup.create_backup(self.passphrase, link, self.db)

    def test_rejects_short_passphrase_and_invalid_source(self):
        with self.assertRaises(backup.BackupError):
            backup.create_backup('short', self.root / 'bad.bhenc', self.db)
        self.assertFalse((self.root / 'bad.bhenc').exists())
        with self.assertRaises(backup.BackupError):
            backup.create_backup(self.passphrase, self.root / 'missing.bhenc', self.root / 'missing.sqlite3')

    def test_verify_cli_without_password_arguments(self):
        encrypted = backup.create_backup(self.passphrase, self.root / 'encrypted.bhenc', source_db=self.db)
        with patch('app.backup.getpass.getpass', return_value=self.passphrase):
            self.assertEqual(backup.main(['verify', str(encrypted)]), 0)


if __name__ == '__main__':
    unittest.main()
