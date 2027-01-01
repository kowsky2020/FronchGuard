"""Offline v8/v9 file transitions. Never start HLDS or touch LAB04 configuration."""
import hashlib
from pathlib import Path
import shutil
import sys
import tempfile

NAMES = ("fronchguard_mm_i386.so", "approved-integrity.tsv")
PINS = {
    8: ("bd4b17e92c2e824c573388feb6cd4efa8ad43f63bebd71ff04df65b451c351a1",
        "d250bf185065f7beecab685be7eac78a2248ec7a001f44c7b7d54176628489a8"),
    9: ("7342561fb251cc6e2c42210d5d82486e1b659e2535b50f084780b0c8851e2678",
        "c86dcb74456d982fc33d0e470ae432cdc17adedc6f9ca0250c94007e875b33b1"),
}


def hashes(paths):
    return tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in paths)


def rehearse(old, lab):
    sources = {8: [old / name for name in NAMES],
               9: [lab / "dlls" / NAMES[0], lab / "configs" / NAMES[1]]}
    with tempfile.TemporaryDirectory() as temp:
        live = [Path(temp) / name for name in NAMES]
        for version in (8, 9, 8, 9):
            if hashes(sources[version]) != PINS[version]:
                raise ValueError("Unapproved pair")
            for index, src in enumerate(sources[version]):
                shutil.copyfile(src, live[index])
                if index == 0 and live[1].exists() and hashes(live) in PINS.values():
                    raise ValueError("Mixed pair accepted")
            if hashes(live) != PINS[version]:
                raise ValueError("Invalid transition")
            print("Verified isolated pair", version)


if __name__ == "__main__":
    rehearse(Path(sys.argv[1]), Path(sys.argv[2]))
