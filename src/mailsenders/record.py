"""Read one SPF record: its terms, its syntax errors and its macros (RFC 7208, sections 4.6 and 7)."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote

EXPAND = r"%\{[slodiphcrtvSLODIPHCRTV]\d*[rR]?[.\-+,/_=]*\}|%%|%_|%-"
MACRO_STRING = re.compile(rf"(?:{EXPAND}|[\x21-\x24\x26-\x7e])*")
EXPLAIN = re.compile(rf"(?:{EXPAND}|[\x20-\x24\x26-\x7e])*")
TOPLABEL = r"(?:[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9-]*[A-Za-z0-9])"
DOMAIN_END = re.compile(rf"(?:.*\.{TOPLABEL}\.?|.*(?:{EXPAND}))", re.S)
CIDR = re.compile(r"(?:/(0|[1-9]\d?))?(?://(0|[1-9]\d{0,2}))?$")
LOOKUPS = {"include", "a", "mx", "ptr", "exists", "redirect"}
MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}


class Broken(Exception):
    """A syntax error, with the term that holds it."""

    def __init__(self, term: str, why: str):
        super().__init__(why)
        self.term, self.why = term, why


@dataclass
class Term:
    text: str
    name: str
    sign: str = "+"
    target: str | None = None  # a domain-spec, or a network for ip4 and ip6
    cidr4: int = 32
    cidr6: int = 128
    modifier: bool = False


def domain_spec(text: str, term: str, letters: str = "slodiphv") -> str:
    if not MACRO_STRING.fullmatch(text) or not DOMAIN_END.fullmatch(text):
        raise Broken(term, f'"{text}" is not a complete domain name' if text else "a domain name is missing")
    macros(text, term, letters)
    return text


def macros(text: str, term: str, letters: str) -> None:
    for m in re.finditer(r"%\{(\w)(\d*)", text):
        if m[1].lower() not in letters:
            raise Broken(term, f"the macro letter {m[1]} is not allowed here")
        if m[2] and int(m[2]) == 0:
            raise Broken(term, "a macro cannot keep zero parts")


def parse(record: str) -> list[Term]:
    """Split a record that starts with v=spf1 into terms. Raises Broken on the first syntax error."""
    if not record.isascii():
        raise Broken(record, "the record holds letters outside plain ASCII")
    out, seen = [], set()
    for text in record[6:].split(" "):
        if not text:
            continue
        m = re.match(r"([A-Za-z][A-Za-z0-9\-_.]*)=(.*)$", text, re.S)
        if m:
            name, value = m[1].lower(), m[2]
            if name in ("redirect", "exp"):
                if name in seen:
                    raise Broken(text, f"{name} appears twice")
                seen.add(name)
                out.append(Term(text, name, target=domain_spec(value, text), modifier=True))
            else:
                if not MACRO_STRING.fullmatch(value):
                    raise Broken(text, "the value is not valid")
                macros(value, text, "slodiphvcrt")
                out.append(Term(text, "unknown", modifier=True))
            continue
        out.append(mechanism(text))
    return out


def mechanism(text: str) -> Term:
    m = re.match(r"([+\-?~]?)([A-Za-z0-9]+)(.*)$", text, re.S)
    if not m or m[2].lower() not in MECHANISMS:
        raise Broken(text, "this is not a known SPF term")
    t, rest = Term(text, m[2].lower(), m[1] or "+"), m[3]
    if t.name == "all":
        if rest:
            raise Broken(text, '"all" takes nothing after it')
        return t
    if t.name in ("ip4", "ip6"):
        t.target = network(rest, t)
        return t
    if t.name in ("a", "mx"):
        c = CIDR.search(rest)
        t.cidr4, t.cidr6 = int(c[1] or 32), int(c[2] or 128)
        if c[1] is not None and t.cidr4 > 32 or t.cidr6 > 128:
            raise Broken(text, "the network size is too large")
        t.cidr4 = int(c[1]) if c[1] is not None else 32
        t.cidr6 = int(c[2]) if c[2] is not None else 128
        rest = rest[: c.start()]
    if rest:
        if rest[0] != ":":
            raise Broken(text, "this is not a known SPF term" if rest[0] != "/" else "the network size is not valid here")
        t.target = domain_spec(rest[1:], text)
    elif t.name in ("include", "exists"):
        raise Broken(text, f"{t.name} needs a domain name")
    return t


def network(rest: str, t: Term) -> str:
    m = re.fullmatch(r":([0-9A-Fa-f:.]+)(?:/(0|[1-9]\d{0,2}))?", rest)
    try:
        if not m:
            raise ValueError
        kind, most = (ipaddress.IPv4Address, 32) if t.name == "ip4" else (ipaddress.IPv6Address, 128)
        size = int(m[2]) if m[2] is not None else most
        if size > most:
            raise ValueError
        return f"{kind(m[1])}/{size}"
    except ValueError:
        raise Broken(t.text, f"this is not a valid {t.name} address") from None


def expand(text: str, values: dict) -> str:
    """Fill in the macros. A value can be a function, so that slow ones run only when used."""
    def one(m: re.Match) -> str:
        if not m[1]:
            return {"%%": "%", "%_": " ", "%-": "%20"}[m[0]]
        v = values[m[1].lower()]
        v = v() if callable(v) else v
        if m[2] or m[3] or m[4]:
            parts = re.split("[" + re.escape(m[4] or ".") + "]", v)
            if m[3]:
                parts.reverse()
            v = ".".join(parts[-int(m[2]):] if m[2] else parts)
        return quote(v, safe="-._~") if m[1].isupper() else v
    return re.sub(r"%\{(\w)(\d*)([rR]?)([.\-+,/_=]*)\}|%%|%_|%-", one, text)


def fit(name: str) -> str:
    """Drop labels from the left until the name is at most 253 characters."""
    name = name.rstrip(".")
    while len(name) > 253 and "." in name:
        name = name.split(".", 1)[1]
    return name


def valid(domain: str) -> bool:
    parts = domain.rstrip(".").split(".")
    return len(parts) > 1 and all(0 < len(p) < 64 for p in parts) and not domain.endswith("..") and "[" not in domain
