"""Check one sender against a domain's SPF record, and keep every step (RFC 7208, sections 4 and 5)."""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field

from .dns import DnsFail
from .record import EXPLAIN, LOOKUPS, Broken, Term, expand, fit, macros, parse, valid

RESULT = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}
LIMIT, VOID_LIMIT = 10, 2


class Stop(Exception):
    def __init__(self, result: str, code: str, why: str):
        super().__init__(why)
        self.result, self.code, self.why = result, code, why


@dataclass
class Step:
    depth: int
    domain: str
    term: str
    lookups: int
    outcome: str


@dataclass
class Answer:
    result: str
    code: str  # a short name for the reason
    why: str
    steps: list[Step] = field(default_factory=list)
    lookups: int = 0
    explanation: str | None = None


class Check:
    def __init__(self, dns, ip: str, sender: str, helo: str = "", receiver: str = "unknown"):
        self.dns = dns
        addr = ipaddress.ip_address(ip)
        self.ip = getattr(addr, "ipv4_mapped", None) or addr
        local, _, domain = (sender or helo).rpartition("@")
        self.local, self.sender_domain, self.helo, self.receiver = local or "postmaster", domain, helo, receiver
        self.steps, self.lookups, self.voids, self.names = [], 0, 0, None
        self.fail_exp = None

    def run(self) -> Answer:
        try:
            result, code, why = self.host(self.sender_domain, 0)
        except Stop as s:
            result, code, why = s.result, s.code, s.why
        said = self.explain() if result == "fail" else None
        return Answer(result, code, why, self.steps, self.lookups, said)

    # one record

    def host(self, domain: str, depth: int) -> tuple[str, str, str]:
        domain = domain.rstrip(".") if not domain.endswith("..") else domain
        if not valid(domain):
            return "none", "bad-domain", f'"{domain}" is not a full domain name'
        try:
            texts = self.dns.query(domain, "TXT")
        except DnsFail as e:
            raise Stop("temperror", "dns", f"the DNS did not answer for {domain}: {e}") from None
        records = [t for t in texts or [] if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]
        if not records:
            return "none", "no-record", f"{domain} has no SPF record"
        if len(records) > 1:
            raise Stop("permerror", "two-records", f"{domain} has {len(records)} SPF records, and only one is allowed")
        try:
            terms = parse(records[0])
        except Broken as b:
            raise Stop("permerror", "syntax", f"the record of {domain} has an error in \"{b.term}\": {b.why}") from None
        for t in terms:
            if t.modifier:
                continue
            if self.match(t, domain, depth):
                result = RESULT[t.sign]
                self.note(depth, domain, t, f"matches: {result}")
                self.fail_exp = (domain, next((x for x in terms if x.name == "exp"), None)) if result == "fail" else None
                return result, "match", f'"{t.text}" in the record of {domain} matches'
        redirect = next((t for t in terms if t.name == "redirect"), None)
        if redirect and not any(t.name == "all" for t in terms):
            self.count(redirect, domain, depth)
            target = self.target(redirect, domain)
            self.note(depth, domain, redirect, "go on there")
            got = self.host(target, depth)
            if got[0] == "none":
                raise Stop("permerror", "missing-target", f'"{redirect.text}" in the record of {domain} points to {target}, which has no SPF record')
            return got
        return "neutral", "no-match", f"nothing in the record of {domain} matches, and it does not end with all"

    def note(self, depth: int, domain: str, t: Term, outcome: str) -> None:
        self.steps.append(Step(depth, domain, t.text, self.lookups, outcome))

    def count(self, t: Term, domain: str, depth: int) -> None:
        self.lookups += 1
        if self.lookups > LIMIT:
            self.note(depth, domain, t, f"lookup number {self.lookups}: over the limit")
            raise Stop("permerror", "too-many-lookups", f'"{t.text}" in the record of {domain} is lookup number {self.lookups}, and the limit is {LIMIT}')

    def ask(self, name: str, kind: str) -> list:
        try:
            got = self.dns.query(name, kind) or []
        except DnsFail as e:
            raise Stop("temperror", "dns", f"the DNS did not answer for {name}: {e}") from None
        return got

    def void(self, t: Term, domain: str, name: str) -> None:
        self.voids += 1
        if self.voids > VOID_LIMIT:
            raise Stop("permerror", "too-many-empty", f'"{t.text}" in the record of {domain} asks for {name}, which does not exist. It is empty lookup number {self.voids}, and the limit is {VOID_LIMIT}')

    def target(self, t: Term, domain: str) -> str:
        return fit(expand(t.target, self.values(domain))) if t.target else domain

    def match(self, t: Term, domain: str, depth: int) -> bool:
        if t.name == "all":
            return True
        if t.name in ("ip4", "ip6"):
            net = ipaddress.ip_network(t.target, strict=False)
            hit = net.version == self.ip.version and self.ip in net
        else:
            self.count(t, domain, depth)
            name = self.target(t, domain)
            if t.name == "include":
                self.note(depth, domain, t, "look inside")
                result, _, _ = self.host(name, depth + 1)
                if result == "none":
                    raise Stop("permerror", "missing-target", f'"{t.text}" in the record of {domain} points to {name}, which has no SPF record')
                return result == "pass"
            hit = valid(name) and getattr(self, "do_" + t.name)(t, domain, name)
        if not hit:
            self.note(depth, domain, t, "no match")
        return hit

    def near(self, addresses: list[str], t: Term) -> bool:
        size = t.cidr4 if self.ip.version == 4 else t.cidr6
        return any(self.ip in ipaddress.ip_network(f"{a}/{size}", strict=False) for a in addresses)

    def do_a(self, t: Term, domain: str, name: str) -> bool:
        got = self.ask(name, "A" if self.ip.version == 4 else "AAAA")
        if not got:
            self.void(t, domain, name)
        return self.near(got, t)

    def do_mx(self, t: Term, domain: str, name: str) -> bool:
        hosts = self.ask(name, "MX")
        if not hosts:
            self.void(t, domain, name)
        if len(hosts) > 10:
            raise Stop("permerror", "too-many-mx", f'"{t.text}" in the record of {domain} finds {len(hosts)} mail servers, and the limit is 10')
        return any(self.near(self.ask(h, "A" if self.ip.version == 4 else "AAAA"), t) for h in hosts)

    def do_exists(self, t: Term, domain: str, name: str) -> bool:
        got = self.ask(name, "A")
        if not got:
            self.void(t, domain, name)
        return bool(got)

    def do_ptr(self, t: Term, domain: str, name: str) -> bool:
        name = name.lower()
        return any(n == name or n.endswith("." + name) for n in self.proven())

    def proven(self) -> list[str]:
        """The names of the sending address that also point back to it."""
        if self.names is None:
            self.names = []
            try:
                found = self.dns.query(self.ip.reverse_pointer, "PTR") or []
            except DnsFail:
                found = []
            for n in found[:10]:
                try:
                    if self.near(self.dns.query(n, "A" if self.ip.version == 4 else "AAAA") or [], Term("", "a")):
                        self.names.append(n.rstrip(".").lower())
                except DnsFail:
                    pass
        return self.names

    def values(self, domain: str) -> dict:
        def best() -> str:
            names, d = self.proven(), domain.lower()
            return next((n for n in names if n == d), None) or next((n for n in names if n.endswith("." + d)), None) or (names[0] if names else "unknown")

        dotted = str(self.ip) if self.ip.version == 4 else ".".join(self.ip.exploded.replace(":", "").upper())
        return {"s": f"{self.local}@{self.sender_domain}", "l": self.local, "o": self.sender_domain, "d": domain, "i": dotted, "p": best, "v": "in-addr" if self.ip.version == 4 else "ip6",
                "h": self.helo, "c": str(self.ip), "r": self.receiver, "t": lambda: str(int(time.time()))}

    def explain(self) -> str | None:
        if not self.fail_exp or not self.fail_exp[1]:
            return None
        domain, exp = self.fail_exp
        try:
            got = self.dns.query(self.target(exp, domain), "TXT") or []
            if len(got) != 1 or not got[0].isascii() or not EXPLAIN.fullmatch(got[0]):
                return None
            macros(got[0], exp.text, "slodiphvcrt")
            return expand(got[0], self.values(domain))
        except (DnsFail, Broken):
            return None


def check(dns, ip: str, sender: str, helo: str = "", receiver: str = "unknown") -> Answer:
    return Check(dns, ip, sender, helo, receiver).run()


__all__ = ["LIMIT", "LOOKUPS", "Answer", "check"]
