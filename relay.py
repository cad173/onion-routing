import argparse
import json
import socket
from time import perf_counter

from protocol.crypto import layer_aad, load_keys, open_layer, seal
from protocol.envelope import ACTION_IDS, ENCRYPTED, parse_envelope, send_envelope, split_envelope
from protocol.framing import TIMEOUT, recv_frame, send_frame
from protocol.http_fixture import encode_http_response, fetch_fixture


ALLOWED_ACTIONS = {
    "relay1": ("relay2", "relay3"),
    "relay2": ("relay3",),
    "relay3": ("text", "http_get"),
}


def forward_envelope(action, payload, address, mode):
    if action == ACTION_IDS["http_get"]:
        status, body = fetch_fixture(address, payload)
        return encode_http_response(status, body)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect(address)

        if action == ACTION_IDS["text"]:
            send_frame(sock, payload)
        else:
            send_envelope(sock, payload, mode)

        return recv_frame(sock)


def handle_connection(conn, routes, role, keys):
    start = perf_counter()
    request_bytes = 0
    response_bytes = 0
    mode = None
    action = None
    status = "ok"

    try:
        request = recv_frame(conn)
        request_bytes = len(request)
        mode, envelope = split_envelope(request)

        if mode == ENCRYPTED:
            if keys is None:
                raise ValueError("No encryption keys configured for this relay")
            envelope = open_layer(keys["request"], envelope, layer_aad(role, "request"))

        action, payload = parse_envelope(envelope)
        if action not in routes:
            raise ValueError(f"Action {action} is not allowed on this relay")

        response = forward_envelope(action, payload, routes[action], mode)
        if mode == ENCRYPTED:
            response = seal(keys["response"], response, layer_aad(role, "response"))

        response_bytes = len(response)
        send_frame(conn, response)
    except (ValueError, OSError) as error:
        status = f"error: {error}"

    elapsed = perf_counter() - start
    print(
        f"Mode {mode}, action {action}: {status}, {request_bytes} request bytes, "
        f"{response_bytes} response bytes, {elapsed:.3f} s",
        flush=True,
    )


def start_relay(role, addresses, keys=None):
    address = tuple(addresses[role])
    routes = {}
    for node in ALLOWED_ACTIONS[role]:
        if node == "http_get" and node not in addresses:
            continue
        routes[ACTION_IDS[node]] = tuple(addresses[node])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(address)
        server.listen()

        print(f"{role} listening on {address[0]}:{address[1]}", flush=True)

        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(TIMEOUT)
                handle_connection(conn, routes, role, keys)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("role", choices=ALLOWED_ACTIONS)
    parser.add_argument("--config", default="config/local.json")
    parser.add_argument("--keys", help="Path to this relay's key file")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as config:
        addresses = json.load(config)

    keys = None
    if args.keys:
        try:
            keys = load_keys(args.keys, (args.role,))[args.role]
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")

    start_relay(args.role, addresses, keys)
