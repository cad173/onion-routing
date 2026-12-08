from protocol.framing import send_frame


PLAINTEXT = 0
ENCRYPTED = 1
ACTION_IDS = {"relay1": 1, "relay2": 2, "relay3": 3, "text": 4, "http_get": 5}


def make_envelope(action, payload):
    return bytes([action]) + payload


def send_envelope(sock, envelope, mode=PLAINTEXT):
    send_frame(sock, bytes([mode]) + envelope)


def split_envelope(frame):
    if len(frame) < 2 or frame[0] not in (PLAINTEXT, ENCRYPTED):
        raise ValueError("Invalid routing mode or empty envelope")

    return frame[0], frame[1:]


def parse_envelope(envelope):
    if len(envelope) < 2:
        raise ValueError("Envelope needs an action and a payload")

    action = envelope[0]
    if action not in ACTION_IDS.values():
        raise ValueError(f"Unknown action {action}")

    return action, envelope[1:]
