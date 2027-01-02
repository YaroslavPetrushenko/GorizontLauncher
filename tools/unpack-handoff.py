r"""Decrypts the Gorizont secrets handoff bundle.

Usage:
  python tools/unpack-handoff.py --bundle Gorizont-handoff-secrets.gzh \
      --passphrase-file путь\к\handoff-passphrase.txt --out C:\GorizontHandoffKeys

The bundle uses AES-256-GCM; the key is derived from the separate passphrase with scrypt.
Only Python 3 and `cryptography` are required. Never put the passphrase in the same folder
as the bundle. The script prints file names and purposes, not secret contents.
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"GORIZONT-HANDOFF-AESGCM-1\n"
SALT_LEN = 16
NONCE_LEN = 12
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1


def derive(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase)


def encrypt(plaintext: bytes, passphrase: bytes) -> bytes:
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    key = derive(passphrase, salt)
    return MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, plaintext, MAGIC)


def decrypt(bundle: bytes, passphrase: bytes) -> bytes:
    if not bundle.startswith(MAGIC):
        raise ValueError("This is not a Gorizont encrypted handoff bundle")
    offset = len(MAGIC)
    salt = bundle[offset:offset + SALT_LEN]
    nonce = bundle[offset + SALT_LEN:offset + SALT_LEN + NONCE_LEN]
    ciphertext = bundle[offset + SALT_LEN + NONCE_LEN:]
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("The bundle is truncated")
    key = derive(passphrase, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, MAGIC)


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--passphrase-file", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    passphrase = Path(args.passphrase_file).read_text(encoding="ascii").strip()
    if len(passphrase) < 24:
        raise SystemExit("Passphrase file must contain at least 24 ASCII characters")
    try:
        plaintext = decrypt(Path(args.bundle).read_bytes(), passphrase.encode("ascii"))
    except Exception as exc:
        raise SystemExit(f"Could not decrypt: {type(exc).__name__}. Check the bundle and passphrase file.") from exc
    data = json.loads(plaintext.decode("utf-8"))
    if data.get("schema") != 1 or not isinstance(data.get("files"), dict):
        raise SystemExit("Unsupported handoff bundle format")
    out = Path(args.out).expanduser().resolve()
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"Refusing to overwrite a non-empty directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    for name, item in data["files"].items():
        if Path(name).name != name or name in {"", ".", ".."}:
            raise SystemExit(f"Unsafe file name in bundle: {name!r}")
        content = base64.b64decode(item["content_b64"], validate=True)
        if hashlib.sha256(content).hexdigest() != item["sha256"]:
            raise SystemExit(f"Checksum mismatch in decrypted file: {name}")
        target = out / name
        target.write_bytes(content)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        print(f"restored: {name} — {item.get('purpose', '')}")
    print(f"Restored {len(data['files'])} files into {out}")
    print("Keep this folder private. Give server TLS files only to the server administrator, and signing keys only to their signers.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
