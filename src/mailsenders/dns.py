"""Two ways to answer DNS questions: a small file of made-up records, or a real name server."""
from __future__ import annotations

import ipaddress
import json
import secrets
import socket
import struct
from pathlib import Path

KINDS = {"A": 1, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}


class DnsFail(Exception):
    """The question got no usable answer. This is not the same as an empty answer."""


class Zone:
    """Records from a dictionary: {"example.com": {"TXT": ["v=spf1 -all"], "MX": ["mail.example.com"]}}"""

    def __init__(self, records: dict):
        self.records = {k.rstrip(".").lower(): v for k, v in records.items()}

    @classmethod
    def load(cls, path: str) -> Zone:
        got = json.loads(Path(path).read_text(encoding="utf-8"))
        got = got.get("zone", got) if isinstance(got, dict) else None
        if not isinstance(got, dict) or not all(isinstance(v, dict) for v in got.values()):
            raise ValueError("the zone file is not a list of names and records")
        return cls(got)

    def query(self, name: str, kind: str) -> list[str]:
        here = self.records.get(name.rstrip(".").lower(), {})
        if here.get("fails"):
            raise DnsFail("no answer")
        for _ in range(10):
            if kind in here or "CNAME" not in here:
                return list(here.get(kind, []))
            here = self.records.get(here["CNAME"].rstrip(".").lower(), {})
        return []


class Live:
    """A plain DNS client for one name server, over UDP and then TCP for long answers."""

    def __init__(self, server: str | None = None, wait: float = 4.0):
        self.server, self.wait, self.seen = server or first_server(), wait, {}

    def query(self, name: str, kind: str) -> list[str]:
        key = (name.rstrip(".").lower(), kind)
        if key not in self.seen:
            self.seen[key] = self.fetch(*key)
        return self.seen[key]

    def fetch(self, name: str, kind: str) -> list[str]:
        ident = secrets.randbelow(65536)
        try:
            labels = b"".join(bytes([len(p)]) + p for p in (x.encode("ascii") for x in name.split(".")))
        except (UnicodeEncodeError, ValueError):
            return []
        question = struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">2H", KINDS[kind], 1)
        try:
            raw = self.udp(question, ident)
            if raw[2] & 2:  # cut short, so ask again over TCP
                raw = self.tcp(question)
            return answers(raw, kind)
        except (OSError, IndexError, struct.error) as e:
            raise DnsFail(str(e) or "no answer") from None

    def udp(self, question: bytes, ident: int) -> bytes:
        family = socket.AF_INET6 if ":" in self.server else socket.AF_INET
        for attempt in range(2):
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.settimeout(self.wait)
                s.connect((self.server, 53))
                s.send(question)
                try:
                    raw = s.recv(4096)
                    if raw[:2] == ident.to_bytes(2, "big"):
                        return raw
                except TimeoutError:
                    continue
        raise OSError("timed out")

    def tcp(self, question: bytes) -> bytes:
        with socket.create_connection((self.server, 53), self.wait) as s:
            s.sendall(struct.pack(">H", len(question)) + question)
            raw = b""
            while len(raw) < 2 or len(raw) < 2 + int.from_bytes(raw[:2], "big"):
                more = s.recv(65536)
                if not more:
                    raise OSError("the answer was cut short")
                raw += more
            return raw[2:]


def first_server() -> str:
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) > 1 and parts[0] == "nameserver":
                return parts[1].split("%")[0]
    except OSError:
        pass
    return "127.0.0.1"


def read_name(raw: bytes, at: int) -> tuple[str, int]:
    parts, end, hops = [], None, 0
    while raw[at]:
        n = raw[at]
        if n >= 192:
            end = end or at + 2
            at = int.from_bytes(raw[at:at + 2], "big") & 0x3FFF
            hops += 1
            if hops > 40:
                raise IndexError("a loop in the answer")
            continue
        parts.append(raw[at + 1:at + 1 + n].decode("latin-1"))
        at += n + 1
    return ".".join(parts), end or at + 1


def answers(raw: bytes, kind: str) -> list[str]:
    code = raw[3] & 15
    if code == 3:
        return []
    if code:
        raise DnsFail(f"error code {code}")
    asked, count = struct.unpack(">2H", raw[4:8])
    at, out = 12, []
    for _ in range(asked):
        at = read_name(raw, at)[1] + 4
    for _ in range(count):
        at = read_name(raw, at)[1]
        what, _, _, size = struct.unpack(">2HIH", raw[at:at + 10])
        at += 10
        data = raw[at:at + size]
        if what == KINDS[kind]:
            if kind in ("A", "AAAA"):
                out.append(str(ipaddress.ip_address(data)))
            elif kind == "PTR":
                out.append(read_name(raw, at)[0])
            elif kind == "MX":
                out.append((int.from_bytes(data[:2], "big"), read_name(raw, at + 2)[0]))
            else:
                text, i = b"", 0
                while i < len(data):
                    text += data[i + 1:i + 1 + data[i]]
                    i += data[i] + 1
                out.append(text.decode("utf-8", "surrogateescape"))
        at += size
    return [n for _, n in sorted(out) if n] if kind == "MX" else out  # an empty name means "no mail here"
