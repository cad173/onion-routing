import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DEFAULT_KEY_DIR = Path.home() / ".onion-routing" / "keys"
NONCE_SIZE = 12
TAG_SIZE = 16


def layer_aad(role, direction):
    return f"onion-routing-v1:{role}:{direction}".encode("ascii")


def seal(key, data, aad):
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def open_layer(key, blob, aad):
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Invalid encrypted layer")

    nonce = blob[:NONCE_SIZE]
    ciphertext = blob[NONCE_SIZE:]

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as error:
        raise ValueError("Layer authentication failed") from error


def load_keys(filename, roles):
    with Path(filename).expanduser().open(encoding="utf-8") as file:
        if os.fstat(file.fileno()).st_mode & 0o077:
            raise ValueError("Key file must be private. Run chmod 600 on the file.")

        stored_keys = json.load(file)

    if not isinstance(stored_keys, dict) or set(stored_keys) != set(roles):
        raise ValueError(f"Expected a key file for {', '.join(roles)}")

    keys = {}
    for role in roles:
        try:
            request_key = bytes.fromhex(stored_keys[role]["request"])
            response_key = bytes.fromhex(stored_keys[role]["response"])
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"Invalid key file for {role}") from error

        if len(request_key) != 32 or len(response_key) != 32:
            raise ValueError(f"Keys for {role} must be 256 bits")

        keys[role] = {"request": request_key, "response": response_key}

    return keys
