"""Compare D6 diagnostics with operator expectations. Never authorize a session."""
import argparse
import json
from pathlib import Path
import re
from datetime import datetime, timezone

PACKAGE = "be9b0e293938985beff7efc9ff740156fa1cf29676bba9156f173ee6ffc6b41c"
PACKAGES = {
    "FG-D6-1": PACKAGE,
    "FG-BETA-1": "0ed3955f5a36ccdb3013a552409962df3dbf4f3542c53ed2d5405762222fbc04",
}
ACCEPTED = {
    "UEFI": {"ON"}, "BOOT": {"ON", "MEASURED_ON"}, "TPM": {"STORAGE"},
    "VBS": {"ON"}, "HVCI": {"ON"}, "KMCI": {"ON", "NATIVE_CI"},
    "DRIVERS": {"FILE_ACTIVE", "HVCI_BLOCKLIST"}, "UPDATES": {"MONTHLY", "SECURITY"}
}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def inspect(data, expected):
    if len(data) > 4096:
        raise ValueError("oversized diagnostic")
    doc = json.loads(data.decode("utf8"), object_pairs_hook=unique)
    if not isinstance(doc, dict) or set(doc) != {
        "format", "utc", "build", "package", "verified", "ready", "readings"
    }:
        raise ValueError("unexpected fields")
    if doc["format"] not in PACKAGES or doc["package"] != PACKAGES[doc["format"]] or doc["verified"] is not True:
        raise ValueError("wrong package or incomplete verification")
    if type(doc["ready"]) is not bool or not re.fullmatch(r"[0-9]{1,6}(\.[0-9]{1,6}){3}", doc["build"]):
        raise ValueError("invalid status or build")
    when = datetime.fromisoformat(doc["utc"].replace("Z", "+00:00"))
    if when.tzinfo != timezone.utc or when > datetime.now(timezone.utc):
        raise ValueError("invalid timestamp")
    readings = doc["readings"]
    if not isinstance(readings, dict) or readings.keys() != ACCEPTED.keys():
        raise ValueError("incomplete evidence")
    if not all(isinstance(code, str) and re.fullmatch("[A-Z0-9_]{1,40}", code)
               for code in readings.values()):
        raise ValueError("invalid reading")
    negative = [k for k, allowed in ACCEPTED.items() if readings[k] not in allowed]
    if doc["ready"] and negative:
        raise ValueError("contradictory ready result")
    outcome = "ready" if doc["ready"] else "denied"
    return {
        "build": doc["build"], "observed": outcome, "expected": expected,
        "discrepancy": None if expected == "unknown" else outcome != expected,
        "review": negative, "kmci": readings["KMCI"], "drivers": readings["DRIVERS"]
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--expected", choices=("ready", "denied", "unknown"), default="unknown")
    args = parser.parse_args()
    failed = False
    for index, path in enumerate(args.files, 1):
        try:
            with path.open("rb") as f:
                result = inspect(f.read(4097), args.expected)
            failed |= result["discrepancy"] is True
            print(index, json.dumps(result))
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            failed = True
            print(index, "INVALID")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
