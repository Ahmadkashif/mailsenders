"""Fetch the RFC 7208 test suite into data/. It is not kept in this repo."""
import hashlib
import urllib.request
from pathlib import Path

BASE = "https://raw.githubusercontent.com/sdgathman/pyspf/master/test/"
FILES = {
    "rfc7208-tests.yml": "901f561a6e2b1c1590a40a61b1ac7601226fd7045a7aae591a4d25421358d6f9",
    "rfc7208-tests.LICENSE": "5f0966386999bf30ee03e02ee9caab8752ae1aefad317bd6e0646ba636f3e111",
}

out = Path(__file__).parent.parent / "data"
out.mkdir(exist_ok=True)
for name, want in FILES.items():
    ask = urllib.request.Request(BASE + name, headers={"User-Agent": "python-urllib"})
    raw = urllib.request.urlopen(ask, timeout=60).read()
    if hashlib.sha256(raw).hexdigest() != want:
        raise SystemExit(f"{name} has changed since the scores in the README were made")
    (out / name).write_bytes(raw)
    print(name, len(raw), "bytes")
