MAX_FRAME = 1024 * 1024
TIMEOUT = 5


def send_frame(sock, payload):
    msg_len = len(payload)
    if not 0 < msg_len <= MAX_FRAME:
        raise ValueError(f"Invalid frame length {msg_len}")

    header = msg_len.to_bytes(4, "big")
    sock.sendall(header + payload)


def recv_exact(sock, n):
    data = bytearray()

    while len(data) < n:
        chunk = sock.recv(min(n - len(data), 65536))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)

    return bytes(data)


def recv_frame(sock):
    header = recv_exact(sock, 4)
    msg_len = int.from_bytes(header, "big")
    if not 0 < msg_len <= MAX_FRAME:
        raise ValueError(f"Invalid frame length {msg_len}")

    return recv_exact(sock, msg_len)
