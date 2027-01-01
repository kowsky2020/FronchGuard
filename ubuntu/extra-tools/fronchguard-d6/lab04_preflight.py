"""Read-only LAB04 deployment check for a stopped or running HLDS installation."""
import argparse
import hashlib
import json
from pathlib import Path
import stat


LAB = Path("/home/fronchguard-example/account-11")
CONFIG = Path("/etc/fronchguard-lab04/config.json")
MODULE = Path("cstrike/addons/fronchguard/dlls/fronchguard_mm_i386.so")


def digest(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 128 * 1024**2:
        raise ValueError("Invalid module")
    checksum = hashlib.sha256()
    with path.open("rb") as data:
        for chunk in iter(lambda: data.read(65536), b""):
            checksum.update(chunk)
    after = path.lstat()
    if not before.st_ino == after.st_ino or before.st_ctime_ns != after.st_ctime_ns:
        raise ValueError("Module changed during inspection")
    return checksum.hexdigest()


def inspect(candidate, lab=LAB, config=CONFIG):
    actual = digest(candidate / MODULE)
    checks = {
        "same_hlds": (lab / "hlds_linux").samefile(candidate / "hlds_linux"),
        "same_module": (lab / MODULE).samefile(candidate / MODULE),
    }
    try:
        if config.stat().st_size > 4096:
            raise ValueError("Oversized configuration")
        registered = json.loads(config.read_text(encoding="utf-8"))["module_sha256"]
        checks["registered_digest"] = actual == registered
    except PermissionError:
        checks["registered_digest"] = None
    return actual, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        actual, checks = inspect(args.candidate)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print("LAB04 unavailable", type(exc).__name__)
        return 2
    print("module_sha256", actual)
    for name, result in checks.items():
        print(name, {True: "MATCH", False: "MISMATCH", None: "UNKNOWN"}[result])
    # A match cannot prove a current lease, loaded module or supervisor state.
    return 1 if False in checks.values() else 2 if None in checks.values() else 0


if __name__ == "__main__":
    raise SystemExit(main())
