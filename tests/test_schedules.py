"""Synthetic schedule unit and integration checks; no network requests."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from app import schedules
from app import main as application
from app import schedule_worker
NOW=1720000000

class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.old=application.DB
        application.DB=Path(self.tmp.name)/"test.sqlite3"
        application.init_db()
        self.c=application.connect()
        self.db=self.c.__enter__()
    def tearDown(self):
        self.c.__exit__(None,None,None)
        application.DB=self.old
        self.tmp.cleanup()

    def test_requires_confirmation_interval_and_authorization(self):
        for minutes,confirmed in [(10,True),(20,False),(20000,True)]:
            with self.assertRaises(ValueError):
                schedules.create(self.db,1,minutes,confirmed,now=NOW)
        result=schedules.create(self.db,1,15,True,now=NOW)
        self.assertEqual(result["program_id"],1)

    def test_claim_only_once_and_stop_after_pause(self):
        created=schedules.create(self.db,1,15,True,now=NOW)
        first=schedules.claim(self.db,now=NOW)
        self.assertEqual(first["id"],created["id"])
        self.assertFalse(first["paused"])
        self.assertIsNone(schedules.claim(self.db,now=NOW))
        self.assertTrue(schedules.pause(self.db,created["id"],1))
        self.assertIsNone(schedules.claim(self.db,now=NOW+5000))

    def test_worker_processes_preexisting_demo_evidence_only(self):
        created=schedules.create(self.db,1,15,True,now=NOW)
        self.db.commit()
        self.c.__exit__(None,None,None)
        result=schedule_worker.tick(now=NOW)
        self.assertEqual(result["schedule_id"],created["id"])
        self.assertEqual(result["status"],"Completed")
        self.assertGreaterEqual(result["processed"],1)
        self.c=application.connect()
        self.db=self.c.__enter__()

    def test_pauses_if_authorization_revoked(self):
        created=schedules.create(self.db,1,15,True,now=NOW)
        self.db.execute("UPDATE programs SET authorized=0 WHERE id=1")
        claimed=schedules.claim(self.db,now=NOW)
        self.assertTrue(claimed["paused"])
        self.assertEqual(schedules.list_schedules(self.db,1)[0]["enabled"],0)
