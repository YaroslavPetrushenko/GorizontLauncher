r"""Signs modpack.zip for the launcher's GitHub or Google Drive source.

Usage:
  python tools/sign-modpack.py --zip modpack.zip --key %USERPROFILE%\.gorizont-keys\pack-signing.key

Writes modpack.sig next to the zip: base64 Ed25519 signature over the SHA-256 digest of the zip.
For Google Drive upload BOTH modpack.zip and modpack.sig; see docs/DRIVE-HANDOVER.md.
The private key must never be committed, put into Drive or sent in chat.
"""
import argparse, base64, hashlib, os, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PACK_PUBLIC_KEY_B64 = 'a8m9ZliWQz/Ty2SCl4iE/boPMs+ovtc6tPefWxH5go4='

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--zip', required=True)
    ap.add_argument('--key', default=os.path.join(os.path.expanduser('~'), '.gorizont-keys', 'pack-signing.key'))
    args = ap.parse_args()
    key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(open(args.key).read().strip()))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if base64.b64encode(public).decode('ascii') != PACK_PUBLIC_KEY_B64:
        raise SystemExit('This key is not the modpack signing key trusted by the launcher.')
    h = hashlib.sha256()
    with open(args.zip, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    sig = key.sign(h.digest())
    Ed25519PublicKey.from_public_bytes(public).verify(sig, h.digest())
    out = os.path.join(os.path.dirname(os.path.abspath(args.zip)), 'modpack.sig')
    with open(out, 'w', encoding='ascii', newline='\n') as f:
        f.write(base64.b64encode(sig).decode() + '\n')
    print('wrote', out)
    print('zip sha256', h.hexdigest())

if __name__ == '__main__':
    sys.exit(main())
