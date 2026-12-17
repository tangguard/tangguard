"""Negative controls against a private, already populated fixture cache."""

from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe


@contextmanager
def rejected(label, error, message=""):
    try:
        yield
    except error as exc:
        if message not in str(exc):
            raise
        print("Rejected:", label)
    else:
        raise RuntimeError(f"unexpected success: {label}")


def main(cache):
    name, version, archive, attempts = probe.CASES[1]
    stamp, pin = attempts[0]
    data = (cache / pin).read_bytes()
    with rejected("wrong signing authority", subprocess.CalledProcessError):
        probe.authenticate(data, False)
    with rejected("altered signed metadata", subprocess.CalledProcessError):
        probe.authenticate(data.replace(b"Origin: Debian", b"Origin: Forged"), True)
    for when, message in [
        ("20260401T000000Z", "future release"),
        ("20260415T000000Z", "expired at snapshot time"),
    ]:
        with rejected(message, ValueError, message):
            probe.candidate(cache, True, archive, when, pin, name, version)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with rejected("offline miss", ValueError, "offline cache miss"):
            probe.cached(root, True, "", pin)
        for sha in (
            pin,
            "ce736c01fce8387fd47ce097e5837e2b3ed3d343437d60784912a47488abadb1",
            "2cba43d38a2f4ca1ef09a89ccc348fc63a5a43a58850a913bca46c6ceeb007ed",
        ):
            original = (cache / sha).read_bytes()
            (root / sha).write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with rejected("same-size corruption " + sha[:12], ValueError, "hash mismatch"):
                probe.cached(root, True, "", sha, len(original))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
