"""Only synthetic data. Vault tests never contact external services."""
import os
import sqlite3
import unittest
from unittest.mock import patch
from app import vault

PASS="synthetic-vault-password-for-tests-2026"

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.c=sqlite3.connect(":memory:")
        self.c.execute("PRAGMA foreign_keys=ON")
        self.c.execute("CREATE TABLE programs(id INTEGER PRIMARY KEY)")
        self.c.executemany("INSERT INTO programs(id) VALUES(?)",[(1,),(2,)])
        vault.migrate(self.c)
    def tearDown(self):
        self.c.close()

    def test_encrypted_roundtrip_and_program_isolation(self):
        rid=vault.store(self.c,1,"Demo evidence","Synthetic authorization review notes only.",PASS)
        raw=self.c.execute("SELECT ciphertext FROM vault_records WHERE id=?",(rid,)).fetchone()[0]
        self.assertNotIn(b"Synthetic authorization",raw)
        self.assertEqual(vault.retrieve(self.c,1,rid,PASS)["note"],
                         "Synthetic authorization review notes only.")
        with self.assertRaises(vault.VaultError): vault.retrieve(self.c,2,rid,PASS)
        with self.assertRaises(vault.VaultError): vault.retrieve(self.c,1,rid,"wrong-passphrase-of-sufficient-length")
        self.assertEqual(len(vault.list_records(self.c,1)),1)
        self.assertEqual(vault.list_records(self.c,2),[])

    def test_integrity_and_aad_binding(self):
        rid=vault.store(self.c,1,"Case one","Synthetic evidence note text.",PASS)
        self.c.execute("UPDATE vault_records SET label='Case two' WHERE id=?",(rid,))
        with self.assertRaises(vault.VaultError): vault.retrieve(self.c,1,rid,PASS)

    def test_fail_closed_and_reject_sensitive_strings(self):
        with self.assertRaises(vault.VaultError): vault.store(self.c,1,"Demo case","Cookie: sensitive",PASS)
        with self.assertRaises(vault.VaultError): vault.store(self.c,3,"Demo case","Synthetic evidence text",PASS)
        with patch.dict(os.environ, {"BUGHUNT_VAULT_PASSPHRASE":""}):
            with self.assertRaises(vault.VaultError): vault.require_passphrase()

    def test_rotation_and_deletion(self):
        rid=vault.store(self.c,1,"Case one","Synthetic evidence note text.",PASS)
        newer="different-synthetic-passphrase-for-rotation"
        self.assertEqual(vault.rotate(self.c,PASS,newer),1)
        with self.assertRaises(vault.VaultError):vault.retrieve(self.c,1,rid,PASS)
        self.assertEqual(vault.retrieve(self.c,1,rid,newer)["label"],"Case one")
        with self.assertRaises(vault.VaultError):vault.rotate(self.c,"incorrect-passphrase-xxxxxxxx","yet-another-safe-passphrase")
        self.assertTrue(vault.delete(self.c,1,rid))
        self.assertFalse(vault.delete(self.c,1,rid))
