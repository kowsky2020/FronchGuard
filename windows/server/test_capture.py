import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import capture
from test_incidents import LINE


@unittest.skipUnless(sys.platform == "linux", "Linux screen spool")
class Capture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / ("a"*32 + ".log")
        self.path.touch(mode=0o600)
        self.file = Path(tmp.name) / "db"
        self.db = sqlite3.connect(self.file)
        self.addCleanup(self.db.close)
        capture.initialize(self.db)

    def write(self, data):
        with self.path.open("ab") as out:
            out.write(data)
        capture.drain(self.db, self.path)

    def count(self):
        return self.db.execute("SELECT count(*) FROM events").fetchone()[0]

    def test_restart(self):
        self.write(b"private\n" + LINE + LINE[:10])
        self.assertEqual(self.count(), 1)
        self.assertNotIn(b"private", self.path.read_bytes())
        self.db.close()
        self.db = sqlite3.connect(self.file)
        self.addCleanup(self.db.close)
        self.write(LINE[10:].replace(b"seq=3", b"seq=4") + LINE)
        self.assertEqual(self.count(), 2)
        self.assertFalse(any(self.path.read_bytes()))

    def test_long(self):
        self.write(b"x"*65536)
        self.write(LINE)
        self.assertEqual(self.count(), 0)
        self.write(LINE)
        self.assertEqual(self.count(), 1)

    def test_truncate(self):
        self.write(LINE)
        self.path.write_bytes(b"")
        with self.assertRaises(ValueError):
            capture.drain(self.db, self.path)

    def test_link(self):
        os.link(self.path, self.path.with_suffix(".other"))
        with self.assertRaises(ValueError):
            self.write(LINE)
