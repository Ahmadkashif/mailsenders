"""Walk a whole SPF record, count its lookups, test each sender, and try out fixes before suggesting them."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .check import LIMIT, Answer, check
from .dns import DnsFail
from .record import LOOKUPS, Broken, parse

MACRO = "it depends on the sender, so it was not followed"


@dataclass
class Node:
    term: str
    domain: str  # the domain whose record holds this term
    at: int = 0  # which lookup this is, or 0 when it needs none
    inside: list[Node] = field(default_factory=list)
    problem: str | None = None

    def cost(self) -> int:
        return bool(self.at) + sum(n.cost() for n in self.inside)


class Changed:
    """The same DNS answers, but with another SPF record for one domain."""

    def __init__(self, dns, domain: str, record: str):
        self.dns, self.domain, self.record = dns, domain.rstrip(".").lower(), record

    def query(self, name: str, kind: str) -> list[str]:
        if kind == "TXT" and name.rstrip(".").lower() == self.domain:
            return [self.record]
        return self.dns.query(name, kind)


def spf(dns, domain: str) -> list[str]:
    return [t for t in dns.query(domain, "TXT") or [] if t.lower().split(" ")[0] == "v=spf1"]


def walk(dns, domain: str, count: list[int] | None = None, path: tuple = ()) -> tuple[list[Node], str | None]:
    """Every term in the order a mail server meets it, as if no term matched."""
    count = count if count is not None else [0]
    try:
        records = spf(dns, domain)
    except DnsFail as e:
        return [], f"the DNS did not answer for {domain}: {e}"
    if len(records) != 1:
        return [], f"{domain} has {len(records)} SPF records, and only one is allowed" if records else f"{domain} has no SPF record"
    try:
        terms = parse(records[0])
    except Broken as b:
        return [], f'"{b.term}": {b.why}'
    out, ended = [], False
    order = [t for t in terms if not t.modifier]
    if not any(t.name == "all" for t in order):
        order += [t for t in terms if t.name == "redirect"]
    for t in order:
        n = Node(t.text, domain)
        out.append(n)
        if ended:
            n.problem = 'it comes after "all", so it is never read'
            continue
        if t.name in LOOKUPS:
            count[0] += 1
            n.at = count[0]
        if t.name in ("include", "redirect"):
            if "%" in t.target:
                n.problem = MACRO
            elif t.target.rstrip(".").lower() in (*path, domain.lower()):
                n.problem = "it leads back to itself"
            elif count[0] <= 60:
                n.inside, n.problem = walk(dns, t.target.rstrip("."), count, (*path, domain.lower()))
        ended = t.name == "all"
    return out, None


def total(nodes: list[Node]) -> int:
    return sum(n.cost() for n in nodes)


def flat(nodes: list[Node], depth: int = 0) -> list[tuple[int, Node]]:
    return [x for n in nodes for x in [(depth, n), *flat(n.inside, depth + 1)]]


@dataclass
class Fix:
    what: str
    record: str
    lookups: int
    passing: list[str]


@dataclass
class Report:
    domain: str
    record: str | None
    nodes: list[Node]
    problem: str | None
    lookups: int
    breaker: Node | None
    senders: dict[str, tuple[str, Answer]]
    notes: list[str]
    fixes: list[Fix]

    @property
    def fine(self) -> bool:
        broken = any(n.problem and n.problem != MACRO for _, n in flat(self.nodes) if n.at)
        open_door = any(n.term.lower() in ("all", "+all") for n in self.nodes)
        return not (self.problem or self.lookups > LIMIT or broken or open_door) and all(a.result == "pass" for _, a in self.senders.values())


def test(dns, domain: str, senders: dict[str, str]) -> dict[str, tuple[str, Answer]]:
    return {name: (ip, check(dns, ip, f"postmaster@{domain}")) for name, ip in senders.items()}


def audit(dns, domain: str, senders: dict[str, str]) -> Report:
    domain = domain.rstrip(".").lower()
    nodes, problem = walk(dns, domain)
    try:
        records = spf(dns, domain)
    except DnsFail:
        records = []
    lines = flat(nodes)
    breaker = next((n for _, n in lines if n.at == LIMIT + 1), None)
    r = Report(domain, records[0] if len(records) == 1 else None, nodes, problem, total(nodes), breaker, test(dns, domain, senders), [], [])
    for depth, n in lines:
        bare = n.term.lower().lstrip("+")
        if n.problem:
            r.notes.append(f'"{n.term}" in the record of {n.domain}: {n.problem}')
        elif depth == 0 and bare == "all":
            r.notes.append(f'"{n.term}" lets anyone in the world send as {domain}')
        elif bare.split(":")[0] == "ptr":
            r.notes.append(f'"{n.term}" in the record of {n.domain}: the standard says not to use ptr')
    if not problem and nodes and not any(n.term.lower().lstrip("+-~?") == "all" or n.term.lower().startswith("redirect") for n in nodes):
        r.notes.append('the record does not end with "-all" or "~all", so unknown senders are not refused')
    if len(records) > 1:
        words = [w for t in records for w in t.split(" ")[1:] if w]
        ends = [w for w in words if w.lower().lstrip("+-~?") == "all"]
        joined = " ".join(["v=spf1", *dict.fromkeys(w for w in words if w not in ends), *ends[-1:]])
        there = Changed(dns, domain, joined)
        found, bad = walk(there, domain)
        if not bad:
            good = [n for n, (_, a) in test(there, domain, senders).items() if a.result == "pass"]
            r.fixes = [Fix(f"Join the {len(records)} SPF records into one.", joined, total(found), good)]
    if r.record and not problem and not r.fine:
        r.fixes = fixes(dns, r, senders)
    return r


def own_addresses(dns, term: str, domain: str) -> list[str] | None:
    """The addresses behind a plain "a" or "mx" term, as ip4 and ip6 terms."""
    name, _, target = term.lstrip("+").partition(":")
    if name.lower() not in ("a", "mx") or "/" in term or "%" in term:
        return None
    try:
        hosts = [target or domain] if name.lower() == "a" else dns.query(target or domain, "MX")
        got = [(kind, a) for h in hosts for kind in ("A", "AAAA") for a in dns.query(h, kind)]
    except DnsFail:
        return None
    return list(dict.fromkeys(("ip4:" if k == "A" else "ip6:") + a for k, a in got)) or None


def fixes(dns, r: Report, senders: dict[str, str]) -> list[Fix]:
    """Change one thing at a time, in order of how safe it is, and test each new record before showing it."""
    terms = [x for x in r.record.split(" ")[1:] if x]
    out = []

    def attempt(new: list[str], what: str) -> bool:
        nonlocal terms
        record = " ".join(["v=spf1", *new])
        there = Changed(dns, r.domain, record)
        nodes, problem = walk(there, r.domain)
        if problem:
            return False
        good = [n for n, (_, a) in test(there, r.domain, senders).items() if a.result == "pass"]
        terms = new
        out.append(Fix(what, record, total(nodes), good))
        return True

    def lookups() -> int:
        return out[-1].lookups if out else r.lookups

    for n in r.nodes:
        if n.problem and "no SPF record" in n.problem and n.term in terms:
            attempt([t for t in terms if t != n.term], f'Remove "{n.term}". It points to a domain with no SPF record, and that alone breaks the check.')
    # Which top term lets each sender in? Test it alone, so an earlier error cannot hide it.
    used = set()
    for t in terms:
        if "=" in t.split(":")[0] or t[0] in "-~?":
            continue
        alone = Changed(dns, r.domain, f"v=spf1 {t} -all")
        if any(a.result == "pass" for _, a in test(alone, r.domain, senders).values()):
            used.add(t)
    if lookups() > LIMIT:
        for t in list(terms):
            if lookups() <= LIMIT:
                break
            swap = own_addresses(dns, t, r.domain)
            if swap:
                attempt([y for x in terms for y in (swap if x == t else [x])], f'Replace "{t}" with the addresses it stands for. This needs a new edit whenever those addresses change.')
    if lookups() > LIMIT and senders:
        cost = {n.term: n.cost() for n in r.nodes}
        spare = sorted((t for t in terms if t not in used and t.lower().lstrip("+").startswith("include:")), key=lambda t: -cost.get(t, 0))
        for t in spare:
            if lookups() <= LIMIT:
                break
            attempt([x for x in terms if x != t], f'Remove "{t}", which costs {cost.get(t, 0)} lookups. None of the senders you listed uses it. Check first that nobody else does.')
    now = test(Changed(dns, r.domain, " ".join(["v=spf1", *terms])), r.domain, senders)
    for name, (ip, a) in now.items():
        if a.code in ("match", "no-match") and a.result != "pass":
            at = next((i for i, x in enumerate(terms) if x.lower().lstrip("+-~?") == "all" or x.lower().startswith("redirect=")), len(terms))
            kind = f"ip{ipaddress.ip_address(ip).version}"
            attempt([*terms[:at], f"{kind}:{ip}", *terms[at:]], f'Add "{kind}:{ip}" for {name}. Nothing in the record lets it in. If a service sends for you, use the include name it gives you instead.')
    return out
