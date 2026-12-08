from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from typing import NamedTuple

from protocol.framing import TIMEOUT


class Fixture(NamedTuple):
    path: str
    size: int
    sha256: str


FIXTURES = {
    b"index": Fixture(
        "/index.html", 19,
        "c20c44c484cbc124e61c54e794641288bd8a4cb96877f4c8c4b954d1cca9ecb5",
    ),
    b"1k": Fixture(
        "/1k.bin", 1024,
        "785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9",
    ),
    b"16k": Fixture(
        "/16k.bin", 16384,
        "a1f259d4365ed4320c377ce26f5c8c56dcdc9a89e7b641bfd8eabfbbeac86654",
    ),
    b"64k": Fixture(
        "/64k.bin", 65536,
        "7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2",
    ),
}
MAX_HTTP_BODY = max(fixture.size for fixture in FIXTURES.values())
STATUS_BYTES = 2


def get_fixture(fixture_id):
    fixture = FIXTURES.get(fixture_id)
    if fixture is None:
        raise ValueError("Unknown HTTP fixture identifier")
    return fixture


def fetch_fixture(address, fixture_id):
    fixture = get_fixture(fixture_id)
    host, port = address
    connection = HTTPConnection(host, port, timeout=TIMEOUT)
    try:
        connection.request(
            "GET",
            fixture.path,
            headers={
                "Accept-Encoding": "identity",
                "Cache-Control": "no-cache, no-store",
                "Connection": "close",
            },
        )
        with connection.getresponse() as response:
            status = response.status
            body = response.read(MAX_HTTP_BODY + 1)
    except HTTPException as error:
        raise ValueError(f"Invalid HTTP fixture response: {error}") from error
    finally:
        connection.close()

    if len(body) > MAX_HTTP_BODY:
        raise ValueError("HTTP response body exceeds the fixture size limit")
    return status, body


def encode_http_response(status, body):
    return status.to_bytes(STATUS_BYTES, "big") + body


def decode_http_response(payload):
    if not STATUS_BYTES <= len(payload) <= STATUS_BYTES + MAX_HTTP_BODY:
        raise ValueError("Invalid HTTP response frame size")
    return int.from_bytes(payload[:STATUS_BYTES], "big"), payload[STATUS_BYTES:]


def validate_fixture_response(fixture, status, body):
    if status != 200:
        raise ValueError(f"Expected HTTP 200, received {status}")
    if len(body) != fixture.size:
        raise ValueError(f"Expected {fixture.size} body bytes, received {len(body)}")
    if sha256(body).hexdigest() != fixture.sha256:
        raise ValueError("HTTP fixture SHA-256 does not match")
