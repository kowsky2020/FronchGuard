"""Offline prototype for a future signed update feed. NOT installed by H8A.
No database, accounts, arbitrary file routes, keys received from clients,
network requests or installation actions. Production mount requires review.
"""
from dataclasses import dataclass
from pathlib import Path
from hashlib import sha256
import re
import time
from types import MappingProxyType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PREFIX = "/central/descargar/updates412/"
HOST = "play.fronchguard.net.ar"
NAMES = ("update412.txt", "update412.sig", "FronchGuard-Setup.msi", "FronchGuard.exe")
MAX_FILE = 128 * 1024 * 1024
# Deliberately smaller aggregate to leave room for the existing portal.
MAX_TOTAL = 112 * 1024 * 1024
MAX_TIME = 30 * 24 * 60 * 60
FIELDS = ("channel", "sequence", "issued", "expires", "from_launcher_sha256",
          "target_release_sha256", "launcher_size", "launcher_sha256",
          "installer_size", "installer_sha256")
HEX = re.compile(r"[0-9a-f]{64}\Z")
DEC = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")


def need(condition, message="Invalid update feed"):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def decimal(value):
    need(DEC.fullmatch(value))
    n = int(value)
    need(n < 2**64)
    return n


def read_limited(path, limit):
    # Only called on the trusted, administrator-prepared root at load;
    # no pathname is ever resolved from HTTP request data.
    need(path.resolve() == path and path.is_file())
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    need(0 < len(raw) <= limit, "Invalid update object size")
    return raw


@dataclass(frozen=True)
class Transition:
    issued: int
    expires: int
    files: object


def parse(manifest, sig, public_key, source, now):
    need(len(manifest) <= 1024 and len(sig) == 64)
    public_key.verify(sig, manifest)
    need(manifest.isascii() and manifest.endswith(b"\n"))
    lines = manifest.decode("ascii").split("\n")
    need(len(lines) == len(FIELDS) + 2 and lines[0] == "FG-UPDATE-412" and lines[-1] == "")
    values = {}
    for line, name in zip(lines[1:-1], FIELDS):
        prefix = name + "="
        need(line.startswith(prefix))
        values[name] = line[len(prefix):]
    need(values["channel"] == "stable")
    for field in ("from_launcher_sha256", "target_release_sha256", "launcher_sha256", "installer_sha256"):
        need(HEX.fullmatch(values[field]))
    need(values["from_launcher_sha256"] == source)
    need(values["launcher_sha256"] != source)
    for field in ("sequence", "issued", "expires", "launcher_size", "installer_size"):
        values[field] = decimal(values[field])
    need(values["sequence"] > 0)
    need(values["issued"] <= now < values["expires"] and
         0 < values["expires"] - values["issued"] <= MAX_TIME)
    for field in ("launcher_size", "installer_size"):
        need(0 < values[field] <= MAX_FILE)
    return values


class Feed:
    def __init__(self, root, public_key, artifact_limit, clock=time.time):
        """root and public_key come only from reviewed operator configuration.
        artifact_limit must enforce the portal's existing download budget.
        Nothing is published by constructing a Feed.
        """
        need(isinstance(public_key, bytes) and len(public_key) == 32)
        need(callable(artifact_limit))
        key = Ed25519PublicKey.from_public_bytes(public_key)
        root = Path(root).absolute()
        need(root.resolve() == root and root.is_dir())
        now = int(clock())
        self._clock = clock
        self._artifact_limit = artifact_limit
        transitions = {}
        pool = {}
        total = 0
        dirs = list(root.iterdir())
        need(len(dirs) <= 4, "Too many transitions")
        for folder in sorted(dirs):
            source = folder.name
            need(HEX.fullmatch(source) and folder.resolve() == folder and folder.is_dir())
            need({p.name for p in folder.iterdir()} == set(NAMES))
            manifest = read_limited(folder / NAMES[0], 1024)
            sig = read_limited(folder / NAMES[1], 64)
            v = parse(manifest, sig, key, source, now)
            files = {NAMES[0]: manifest, NAMES[1]: sig}
            total += len(manifest) + len(sig)
            need(total <= MAX_TOTAL)
            for name, kind in ((NAMES[2], "installer"), (NAMES[3], "launcher")):
                size = v[kind + "_size"]
                pin = v[kind + "_sha256"]
                # Verify each source's own file even when the bytes are shared.
                need(size <= MAX_TOTAL and total + (0 if pin in pool else size) <= MAX_TOTAL)
                raw = read_limited(folder / name, size)
                need(len(raw) == size and digest(raw) == pin)
                if pin not in pool:
                    pool[pin] = raw
                    total += size
                files[name] = pool[pin]
            transitions[source] = Transition(v["issued"], v["expires"], MappingProxyType(files))
        self._transitions = MappingProxyType(transitions)

    def __call__(self, env, start):
        path = env.get("PATH_INFO", "")
        method = env.get("REQUEST_METHOD")
        base_headers = [("Cache-Control", "private, no-store"), ("X-Content-Type-Options", "nosniff"),
                        ("Cross-Origin-Resource-Policy", "same-origin")]
        def deny():
            start("404 Not Found", base_headers + [("Content-Length", "0")])
            return [b""]
        if (not isinstance(path, str) or not path.startswith(PREFIX) or
                env.get("REMOTE_ADDR") != "127.0.0.1" or env.get("HTTP_HOST") != HOST or
                method not in ("GET", "HEAD") or env.get("QUERY_STRING") or
                "HTTP_ORIGIN" in env or "HTTP_COOKIE" in env or "HTTP_AUTHORIZATION" in env or
                "HTTP_X_FG_INVITE" in env or "HTTP_RANGE" in env):
            return deny()
        tail = path[len(PREFIX):].split("/")
        if len(tail) != 2 or tail[1] not in NAMES:
            return deny()
        transition = self._transitions.get(tail[0])
        if transition is None or not transition.issued <= int(self._clock()) < transition.expires:
            return deny()
        name = tail[1]
        if method == "GET" and name in NAMES[2:]:
            try:
                self._artifact_limit()
            except Exception:
                return deny()
        data = transition.files[name]
        start("200 OK", base_headers + [("Content-Type", "application/octet-stream"),
                                        ("Content-Length", str(len(data)))])
        return [data if method == "GET" else b""]
