r"""Signs launcher installers for the built-in Ed25519 verifier.

Usage:
  python tools/sign-launcher.py --key %USERPROFILE%/.gorizont-keys/launcher-signing.key file1 file2 ...

For each installer writes <file>.sig next to it: base64 Ed25519 signature over the SHA-256 of the
exact file bytes. The private key must never be committed or copied into the launcher.
"""
import argparse
import base64
import hashlib
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

EXPECTED_PUBLIC_KEY = "BPTEZgXwF6AHRAkJfwESVwBibXV55+RUsGlj/ZuqGU0="


def sha256(path: Path) -> bytes:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.digest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--key", default=os.path.join(os.path.expanduser("~"), ".gorizont-keys", "launcher-signing.key"))
    parser.add_argument("files", nargs="+")
    args = parser.parse_args()
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(Path(args.key).read_text(encoding="ascii").strip()))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if base64.b64encode(public).decode("ascii") != EXPECTED_PUBLIC_KEY:
        raise SystemExit("This is not the launcher signing key built into Gorizont Launcher 2.0.0")
    for filename in args.files:
        path = Path(filename).resolve()
        if not path.is_file():
            raise SystemExit(f"Not an installer file: {path}")
        signature = key.sign(sha256(path))
        output = path.with_name(path.name + ".sig")
        output.write_text(base64.b64encode(signature).decode("ascii") + "\n", encoding="ascii")
        print(f"signed {path.name} -> {output.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
