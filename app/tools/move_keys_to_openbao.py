"""Move the CMS keys from files into OpenBao (ADR-008). Run once per environment, by an operator, in this order:

1. import-signing-key: puts today's license signing key into Transit as `license-signing`, so the public key and
   every license ADPI already holds stay valid. Needs an admin (root) token, asked for and never shown.
       python -m app.tools.move_keys_to_openbao import-signing-key --key-file /run/keys/license_signing_key.pem
2. rewrap: re-wraps every customer's feed key from the file root key to OpenBao's `feed-root`. Uses the API's own
   AppRole (OPENBAO_ADDR, OPENBAO_ROLE_ID, OPENBAO_SECRET_ID_FILE) and DATABASE_URL. A dry run unless --apply.
       python -m app.tools.move_keys_to_openbao rewrap --root-key-file /run/keys/feed_root_key [--apply]

Both are safe to run again: the import refuses when the key already exists, and rewrap skips keys already moved.
"""
import argparse
import base64
import getpass
import os
import sys
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding
from sqlalchemy import select

from app.core.openbao import OpenBaoClient
from app.database.connection import make_engine, make_session_factory, session_scope
from app.database.tenant import scope_to_customer
from app.modules.customers.models import Customer
from app.modules.feeds.models import CustomerKey
from app.modules.feeds.vault import FileRootKey, OpenBaoRootKey, wrap_context
from app.modules.licenses.signer import OPENBAO_KEY_NAME, FileSigner, OpenBaoSigner

TIMEOUT_SECONDS = 10.0


# ---------- 1. license signing key ----------

def wrap_for_import(wrapping_key_pem: str, private_key: Ed25519PrivateKey) -> str:
    """OpenBao's import format (BYOK): a fresh AES-256 key wrapped by OpenBao's RSA key (OAEP, SHA-256), then the
    PKCS#8 key wrapped by that AES key (RFC 5649 key wrap with padding)."""
    wrapping_key = serialization.load_pem_public_key(wrapping_key_pem.encode())
    ephemeral = os.urandom(32)
    wrapped_ephemeral = wrapping_key.encrypt(ephemeral, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                                     algorithm=hashes.SHA256(), label=None))
    pkcs8 = private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())
    return base64.b64encode(wrapped_ephemeral + aes_key_wrap_with_padding(ephemeral, pkcs8)).decode()


def import_signing_key(addr: str, admin_token: str, key_file: Path, *,
                       transport: httpx.BaseTransport | None = None) -> str:
    """Imports the key and returns its fingerprint, checked against the file's."""
    private_key = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit(f"{key_file} is not an Ed25519 private key.")
    expected = FileSigner(private_key)
    with httpx.Client(base_url=addr.rstrip("/") + "/v1/", timeout=TIMEOUT_SECONDS, transport=transport,
                      headers={"X-Vault-Token": admin_token}) as http:
        if http.get(f"transit/keys/{OPENBAO_KEY_NAME}").status_code == 200:
            raise SystemExit(f"OpenBao already has transit/keys/{OPENBAO_KEY_NAME}; nothing imported.")
        wrapping = http.get("transit/wrapping_key")
        _check(wrapping, "read the wrapping key")
        body = {"ciphertext": wrap_for_import(wrapping.json()["data"]["public_key"], private_key),
                "type": "ed25519", "hash_function": "SHA256", "exportable": False,
                "allow_plaintext_backup": False}
        _check(http.post(f"transit/keys/{OPENBAO_KEY_NAME}/import", json=body), "import the signing key")
        stored = http.get(f"transit/keys/{OPENBAO_KEY_NAME}").json()["data"]
    imported = base64.b64decode(stored["keys"][str(stored["latest_version"])]["public_key"])
    own = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if imported != own:
        raise SystemExit("The imported public key differs from the file's. Delete the OpenBao key and try again.")
    return expected.fingerprint


def _check(response: httpx.Response, what: str) -> None:
    if response.status_code not in (200, 204):
        raise SystemExit(f"Could not {what}: OpenBao answered {response.status_code} {response.text[:200]}")


# ---------- 2. customer feed keys ----------

def rewrap(session_factory, file_root: FileRootKey, bao_root: OpenBaoRootKey, *, apply: bool) -> dict:
    """All customers in one transaction: either every key moves or none does. Each new wrap is opened again
    before the row is changed."""
    counts = {"customers": 0, "moved": 0, "alreadyMoved": 0, "noKey": 0}
    with session_scope(session_factory) as session:
        for customer in session.scalars(select(Customer).order_by(Customer.id)).all():
            counts["customers"] += 1
            scope_to_customer(session, customer.id)
            row = session.scalars(select(CustomerKey).where(CustomerKey.customer_id == customer.id)).first()
            if row is None:
                counts["noKey"] += 1
                continue
            if row.root_key_id == bao_root.key_id:
                counts["alreadyMoved"] += 1
                continue
            context = wrap_context(str(customer.public_id))
            secret = file_root.unwrap(row.wrapped_private_key, context)
            wrapped = bao_root.wrap(secret, context)
            if bao_root.unwrap(wrapped, context) != secret:
                raise SystemExit(f"Customer {customer.id}: the new wrap does not open; nothing changed.")
            row.wrapped_private_key, row.root_key_id = wrapped, bao_root.key_id
            counts["moved"] += 1
        if not apply:
            session.rollback()
    return counts


# ---------- command line ----------

def _env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"{name} is not set.")
    return value


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("import-signing-key", help="Import the license signing key into OpenBao")
    one.add_argument("--key-file", type=Path, required=True)
    two = commands.add_parser("rewrap", help="Re-wrap customer feed keys with OpenBao (dry run unless --apply)")
    two.add_argument("--root-key-file", type=Path, required=True)
    two.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)

    addr = _env("OPENBAO_ADDR")
    if args.command == "import-signing-key":
        token = getpass.getpass("OpenBao root token (not shown): ").strip()
        print(f"Imported. Fingerprint, same as before: {import_signing_key(addr, token, args.key_file)}")
        return

    client = OpenBaoClient(addr, _env("OPENBAO_ROLE_ID"), Path(_env("OPENBAO_SECRET_ID_FILE")))
    print(f"Signing key in OpenBao, fingerprint: {OpenBaoSigner(client).fingerprint}")
    factory = make_session_factory(make_engine(_env("DATABASE_URL")))
    counts = rewrap(factory, FileRootKey.from_file(args.root_key_file), OpenBaoRootKey(client), apply=args.apply)
    print(("Done: " if args.apply else "Dry run, nothing changed: ") + ", ".join(f"{k} {v}" for k, v in counts.items()))


if __name__ == "__main__":
    main(sys.argv[1:])
