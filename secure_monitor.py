import argparse
import hashlib
import os
import sys

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding


PRIVATE_KEY_FILE = "private_key.pem"
PUBLIC_KEY_FILE = "public_key.pem"


def generate_keys():
    """Generate RSA key pair."""

    if os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE):
        print("✅ Key pair already exists.")
        return

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
        )

    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    print("✅ RSA key pair generated successfully.")
    print(f"🔐 Private Key: {PRIVATE_KEY_FILE}")
    print(f"🔓 Public Key : {PUBLIC_KEY_FILE}")


def load_private_key():
    with open(PRIVATE_KEY_FILE, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=None
        )


def load_public_key():
    with open(PUBLIC_KEY_FILE, "rb") as f:
        return serialization.load_pem_public_key(
            f.read()
        )


def calculate_file_hash(file_path):
    """
    Calculate SHA-256 hash of a file.
    Uses chunked reading for large files.
    """

    hasher = hashlib.sha256()

    with open(file_path, "rb") as f:
        while chunk := f.read(4096):
            hasher.update(chunk)

    return hasher.digest()


def save_signature(file_path):
    """Create and save digital signature."""

    if not os.path.exists(file_path):
        print(f"❌ File not found: {file_path}")
        return

    if not os.path.exists(PRIVATE_KEY_FILE):
        print("❌ Private key not found.")
        print("Run: python secure_monitor.py generate-keys")
        return

    file_hash = calculate_file_hash(file_path)

    private_key = load_private_key()

    signature = private_key.sign(
        file_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    signature_file = file_path + ".sig"

    with open(signature_file, "wb") as f:
        f.write(signature)

    print("✅ Signature created successfully.")
    print(f"📄 Signature file: {signature_file}")


def verify_file(file_path):
    """Verify file integrity."""

    signature_file = file_path + ".sig"

    if not os.path.exists(file_path):
        print(f"❌ File not found: {file_path}")
        return

    if not os.path.exists(signature_file):
        print(f"❌ Signature file not found: {signature_file}")
        return

    if not os.path.exists(PUBLIC_KEY_FILE):
        print("❌ Public key not found.")
        return

    current_hash = calculate_file_hash(file_path)

    with open(signature_file, "rb") as f:
        signature = f.read()

    public_key = load_public_key()

    try:
        public_key.verify(
            signature,
            current_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("✅ File integrity verified.")
        print("🔒 File has not been modified.")

    except Exception:
        print("⚠️ WARNING!")
        print("❌ File modified or signature invalid.")


def main():
    parser = argparse.ArgumentParser(
        description="Secure File Integrity Monitor using RSA Digital Signatures"
    )

    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "generate-keys",
        help="Generate RSA key pair"
    )

    save_parser = subparsers.add_parser(
        "save",
        help="Create digital signature for a file"
    )
    save_parser.add_argument("filename")

    check_parser = subparsers.add_parser(
        "check",
        help="Verify file integrity"
    )
    check_parser.add_argument("filename")

    args = parser.parse_args()

    if args.command == "generate-keys":
        generate_keys()

    elif args.command == "save":
        save_signature(args.filename)

    elif args.command == "check":
        verify_file(args.filename)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
