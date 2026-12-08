import argparse
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from protocol.crypto import DEFAULT_KEY_DIR


def write_keys(filename, keys):
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(keys, file, indent=4)
        file.write("\n")


def generate_keys(directory):
    if directory.exists():
        raise FileExistsError(f"Key directory already exists: {directory}")

    directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    keys = {}
    for role in ("relay1", "relay2", "relay3"):
        keys[role] = {
            "request": AESGCM.generate_key(bit_length=256).hex(),
            "response": AESGCM.generate_key(bit_length=256).hex(),
        }

    with TemporaryDirectory(dir=directory.parent) as temp:
        staging_directory = Path(temp) / "keys"
        staging_directory.mkdir(mode=0o700)

        write_keys(staging_directory / "client.json", keys)
        for role, relay_keys in keys.items():
            write_keys(staging_directory / f"{role}.json", {role: relay_keys})

        staging_directory.rename(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_KEY_DIR)
    args = parser.parse_args()

    directory = args.output_dir.expanduser()
    try:
        generate_keys(directory)
    except OSError as error:
        parser.exit(1, f"{error}\n")

    print(f"Key files written to {directory}")
