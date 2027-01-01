import json
import unittest
from compatibility import inspect, PACKAGE, PACKAGES


class Compatibility(unittest.TestCase):
    def setUp(self):
        self.doc = dict(format="FG-D6-1", build="10.0.26300.0", package=PACKAGE,
                        utc="2026-01-01T01:00:00.0000000Z", verified=True, ready=True,
                        readings=dict(UEFI="ON", BOOT="MEASURED_ON", TPM="STORAGE", VBS="ON",
                                      HVCI="ON", KMCI="NATIVE_CI", DRIVERS="HVCI_BLOCKLIST",
                                      UPDATES="SECURITY"))

    def check(self, expected="ready"):
        return inspect(json.dumps(self.doc).encode(), expected)

    def test_expected(self):
        self.assertIsNone(self.check("unknown")["discrepancy"])
        self.assertFalse(self.check()["discrepancy"])
        self.assertTrue(self.check("denied")["discrepancy"])
        self.assertEqual(self.check()["drivers"], "HVCI_BLOCKLIST")
        self.doc["ready"] = False
        self.doc["readings"]["HVCI"] = "STOPPED"
        self.assertTrue(self.check()["discrepancy"])
        self.assertEqual(self.check("denied")["review"], ["HVCI"])

    def test_contradictory(self):
        for key in self.doc["readings"]:
            with self.subTest(key=key):
                original = self.doc["readings"][key]
                self.doc["readings"][key] = "UNKNOWN"
                with self.assertRaises(ValueError):
                    self.check()
                self.doc["readings"][key] = original

    def test_beta_requires_its_own_package(self):
        self.doc["format"] = "FG-BETA-1"
        with self.assertRaises(ValueError):
            self.check()
        self.doc["package"] = PACKAGES["FG-BETA-1"]
        self.assertFalse(self.check()["discrepancy"])
        self.doc["format"] = "FG-D6-1"
        with self.assertRaises(ValueError):
            self.check()

    def test_structure(self):
        with self.assertRaises(ValueError):
            inspect(b'{"ready":true,"ready":false}', "ready")
        for key, value in [("ready", 1), ("verified", False), ("utc", "invalid"),
                           ("package", "other"), ("readings", {})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                inspect(json.dumps({**self.doc, key:value}).encode(), "ready")
