"""Development keys for the CMS (never for production; Part 6 moves the signing key into OpenBao).

    python scripts/dev_keys.py            # writes .keys-dev/license_signing_key.pem and feed_root_key (git-ignored)
    python scripts/dev_keys.py --force    # replace it (every license issued before stops verifying in ADPI)

Then copy the public key ADPI needs (also shown on the CMS's Licenses page):
    python scripts/dev_keys.py --public > ../ADPI-be/app/modules/license/dev_public_key.pem
"""
import argparse
import base64
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY_DIR = Path(__file__).resolve().parent.parent / ".keys-dev"
KEY_FILE = KEY_DIR / "license_signing_key.pem"
ROOT_FILE = KEY_DIR / "feed_root_key"           # wraps customer feed keys (ADR-005); OpenBao in Part 6


def write_key(force: bool) -> None:
    if KEY_FILE.exists() and not force:
        print(f"{KEY_FILE} already exists; pass --force to replace it.")
        if not ROOT_FILE.exists():
            ROOT_FILE.write_text(base64.b64encode(os.urandom(32)).decode())
            print(f"Wrote {ROOT_FILE}")
        return
    KEY_DIR.mkdir(exist_ok=True)
    pem = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption())
    KEY_FILE.write_bytes(pem)
    KEY_FILE.chmod(0o600)
    print(f"Wrote {KEY_FILE}")
    if not ROOT_FILE.exists() or force:
        ROOT_FILE.write_text(base64.b64encode(os.urandom(32)).decode())
        ROOT_FILE.chmod(0o600)
        print(f"Wrote {ROOT_FILE} (replacing it makes every stored feed unreadable)")


def print_public() -> None:
    key = serialization.load_pem_private_key(KEY_FILE.read_bytes(), password=None)
    sys.stdout.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--public", action="store_true", help="print the public key for ADPI")
    args = parser.parse_args()
    print_public() if args.public else write_key(args.force)
