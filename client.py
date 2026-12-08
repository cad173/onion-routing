import argparse
import json
import socket

from protocol.crypto import DEFAULT_KEY_DIR, layer_aad, load_keys, open_layer, seal
from protocol.envelope import ACTION_IDS, ENCRYPTED, PLAINTEXT, make_envelope, send_envelope
from protocol.framing import TIMEOUT, recv_frame, send_frame
from protocol.http_fixture import (
    FIXTURES,
    decode_http_response,
    fetch_fixture,
    get_fixture,
    validate_fixture_response,
)


PATHS = {
    "C0": (),
    "C1": ("relay3",),
    "C2": ("relay1", "relay3"),
    "C3": ("relay1", "relay2", "relay3"),
}

ENCRYPTED_PATHS = {
    "C4": PATHS["C1"],
    "C5": PATHS["C2"],
    "C6": PATHS["C3"],
}


def send_request(message, path, addresses, keys=None, *, destination_action=ACTION_IDS["text"]):
    first_node = path[0] if path else "text"
    mode = ENCRYPTED if keys is not None else PLAINTEXT

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect(tuple(addresses[first_node]))

        if not path:
            send_frame(sock, message)
            return recv_frame(sock)

        envelope = message
        action = destination_action
        for node in reversed(path):
            envelope = make_envelope(action, envelope)
            if mode == ENCRYPTED:
                envelope = seal(keys[node]["request"], envelope, layer_aad(node, "request"))
            action = ACTION_IDS[node]

        send_envelope(sock, envelope, mode)
        response = recv_frame(sock)

        if mode == ENCRYPTED:
            for node in path:
                response = open_layer(keys[node]["response"], response, layer_aad(node, "response"))

        return response


def request_http_fixture(fixture_id, path, addresses, keys=None):
    fixture = get_fixture(fixture_id)
    if path:
        response = send_request(
            fixture_id,
            path,
            addresses,
            keys,
            destination_action=ACTION_IDS["http_get"],
        )
        status, body = decode_http_response(response)
    else:
        address = addresses.get("http_get")
        if address is None:
            raise ValueError("No HTTP fixture server configured")
        status, body = fetch_fixture(address, fixture_id)

    validate_fixture_response(fixture, status, body)
    return body


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case", nargs="?", default="C0", choices=(*PATHS, *ENCRYPTED_PATHS))
    parser.add_argument("--config", default="config/local.json")
    parser.add_argument("--keys", default=DEFAULT_KEY_DIR / "client.json")
    parser.add_argument("--http", action="store_true", help="Request the local HTTP fixtures")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as config:
        addresses = json.load(config)

    keys = None
    if args.case in ENCRYPTED_PATHS:
        path = ENCRYPTED_PATHS[args.case]
        try:
            keys = load_keys(args.keys, PATHS["C3"])
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    else:
        path = PATHS[args.case]

    failed = False
    if args.http:
        for fixture_id in FIXTURES:
            label = fixture_id.decode("ascii")
            try:
                body = request_http_fixture(fixture_id, path, addresses, keys)
            except (OSError, ValueError) as error:
                print(f"{args.case} HTTP {label}: FAIL: {error}")
                failed = True
            else:
                print(f"{args.case} HTTP {label}: PASS ({len(body)} bytes)")
        raise SystemExit(int(failed))

    messages = [b"Hello", b"A" * 1024, b"A" * 65536]
    for message in messages:
        size = len(message)
        try:
            response = send_request(message, path, addresses, keys)
        except (OSError, ValueError) as error:
            print(f"{args.case}: FAIL ({size} bytes): {error}")
            raise SystemExit(1)

        if response == message:
            print(f"{args.case}: PASS ({size} bytes)")
        else:
            print(f"{args.case}: FAIL ({size} bytes)")
            failed = True

    if failed:
        raise SystemExit(1)
