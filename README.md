# FileLock

A small command-line tool I use to practise applied cryptography in Python. It locks a file with a password and unlocks it again.

## How it works
- **scrypt** turns the password into a 256-bit key and makes guessing slow.
- **AES-256-GCM** encrypts the file and detects any change to it.
- A new random salt and nonce are used for every encryption.

## Setup
    pip install -r requirements.txt

## Use
    python filelock.py encrypt notes.txt notes.locked
    python filelock.py decrypt notes.locked notes_open.txt

## Tests
    python -m unittest

## Limits
This is a learning project and has not been security audited. It loads the whole file into memory, so it is not suited to very large files. A forgotten password cannot be recovered.
