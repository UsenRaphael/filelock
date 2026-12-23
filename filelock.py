"""FileLock: password-based file encryption (AES-256-GCM + scrypt).

Setup:   pip install cryptography
Encrypt: python filelock.py encrypt notes.txt notes.locked
Decrypt: python filelock.py decrypt notes.locked notes_open.txt
"""
import argparse, getpass, os, sys
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"FLK1"  # identifies our file format


def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password into a 256-bit key; scrypt makes guessing slow."""
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def encrypt(data: bytes, password: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)  # fresh every time
    sealed = AESGCM(derive_key(password, salt)).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + sealed


def decrypt(blob: bytes, password: str) -> bytes:
    if blob[:4] != MAGIC:
        raise ValueError("Not a FileLock file.")
    salt, nonce, sealed = blob[4:20], blob[20:32], blob[32:]
    try:
        return AESGCM(derive_key(password, salt)).decrypt(nonce, sealed, MAGIC)
    except InvalidTag:
        raise ValueError("Wrong password, or the file was changed.")


def main():
    p = argparse.ArgumentParser(description="Encrypt or decrypt a file.")
    p.add_argument("mode", choices=["encrypt", "decrypt"])
    p.add_argument("source")
    p.add_argument("target")
    a = p.parse_args()
    if os.path.exists(a.target):
        sys.exit("Target already exists; choose another name.")
    password = getpass.getpass("Password: ")
    if a.mode == "encrypt":
        if len(password) < 8:
            sys.exit("Use at least 8 characters.")
        if password != getpass.getpass("Repeat password: "):
            sys.exit("Passwords do not match.")
    try:
        with open(a.source, "rb") as f:
            data = f.read()
        result = (encrypt if a.mode == "encrypt" else decrypt)(data, password)
    except (OSError, ValueError) as e:
        sys.exit(str(e))
    with open(a.target, "xb") as f:
        f.write(result)
    print(f"Done: {a.target} ({len(result):,} bytes)")


if __name__ == "__main__":
    main()
