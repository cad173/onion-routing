import argparse
import json
import socket

from protocol.framing import TIMEOUT, recv_frame, send_frame


def start_server(address):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(address)
        server.listen()

        print(f"Text server listening on {address[0]}:{address[1]}", flush=True)

        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(TIMEOUT)
                try:
                    payload = recv_frame(conn)
                    send_frame(conn, payload)
                    print(f"Echoed {len(payload)} bytes", flush=True)
                except (ValueError, OSError) as error:
                    print(f"Server error: {error}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config/local.json")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as config:
        addresses = json.load(config)

    start_server(tuple(addresses["text"]))
