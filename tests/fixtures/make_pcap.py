"""Write a small, valid libpcap file with cleartext logins (for the real-TShark test).

Contains: FTP USER/PASS to 127.0.0.1:21, HTTP Basic auth to 127.0.0.1:80, an FTP login to
203.0.113.5 (outside the test scope) and one ordinary HTTP request without credentials.
The password in every login is "hunter2", so tests can check PENTRACE never stores it.
"""

import socket
import struct
from pathlib import Path

PASSWORD = "hunter2"  # noqa: S105 - fake test secret; tests assert it is never stored


def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _packet(src: str, dst: str, sport: int, dport: int, seq: int, payload: bytes) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, 0x18, 65535, 0, 0) + payload
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp),
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + tcp


def write_pcap(path: Path) -> Path:
    client = "10.0.0.9"
    pkts = [
        _packet(client, "127.0.0.1", 40001, 21, 1, b"USER bob\r\n"),
        _packet(client, "127.0.0.1", 40001, 21, 11, f"PASS {PASSWORD}\r\n".encode()),
        _packet(
            client,
            "127.0.0.1",
            40002,
            80,
            1,
            b"GET /admin HTTP/1.1\r\nHost: lab\r\nAuthorization: Basic Ym9iOmh1bnRlcjI=\r\n\r\n",
        ),  # bob:hunter2
        _packet(client, "127.0.0.1", 40003, 80, 1, b"GET / HTTP/1.1\r\nHost: lab\r\n\r\n"),
        _packet(client, "203.0.113.5", 40004, 21, 1, f"PASS {PASSWORD}\r\n".encode()),
    ]
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # linktype 1 = Ethernet
    for i, p in enumerate(pkts):
        out += struct.pack("<IIII", 1_765_000_000 + i, 0, len(p), len(p)) + p
    path.write_bytes(out)
    return path
