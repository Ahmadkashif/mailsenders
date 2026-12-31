"""mailsenders audit DOMAIN, mailsenders check DOMAIN IP, or mailsenders demo"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from .audit import Report, audit, flat
from .check import LIMIT, check
from .dns import Live, Zone
from .record import valid

HERE = Path(__file__).parent / "data"
MEANS = {"pass": "TRUSTED", "fail": "TREATED AS FAKE", "softfail": "SUSPICIOUS", "neutral": "NOT VOUCHED FOR", "none": "NO RECORD", "permerror": "BROKEN RECORD", "temperror": "NO ANSWER"}
NOTE = "This covers SPF only. Mail systems also look at DKIM, DMARC and their own rules."


def show(r: Report) -> str:
    out = [f"{r.domain}: {r.record or 'no usable SPF record'}", ""]
    if r.problem:
        out.append(f"PROBLEM: {r.problem}")
    out.append(f"DNS lookups: {r.lookups} of {LIMIT} allowed" + ("  TOO MANY" if r.lookups > LIMIT else ""))
    for depth, n in flat(r.nodes):
        mark = "  <- goes over the limit" if n is r.breaker else ""
        out.append(f"  {n.at or '':>3} {'  ' * depth}{n.term}" + (f"  <- {n.problem}" if n.problem else mark))
    if r.senders:
        wide = max(map(len, r.senders))
        out += ["", "Senders:"] + [f"  {name:{wide}}  {ip:15}  {MEANS[a.result]} ({a.result}): {a.why}" for name, (ip, a) in r.senders.items()]
    if r.notes:
        out += ["", "Also:"] + [f"  - {n}" for n in r.notes]
    if r.fixes:
        out += ["", "What to change, in this order. Each step was tested with the steps before it:"]
        for i, f in enumerate(r.fixes, 1):
            out.append(f"  {i}. {f.what}\n     After this: {f.lookups} lookups" + (f", {len(f.passing)} of {len(r.senders)} senders trusted" if r.senders else ""))
        out += ["", "The record after all steps:", f"  {r.fixes[-1].record}"]
    return "\n".join(out)


def plain(r: Report) -> dict:
    return {"domain": r.domain, "record": r.record, "fine": r.fine, "problem": r.problem, "lookups": r.lookups, "limit": LIMIT, "over_at": r.breaker and {"term": r.breaker.term, "in_record_of": r.breaker.domain},
            "senders": {n: {"ip": ip, "result": a.result, "reason": a.code, "why": a.why} for n, (ip, a) in r.senders.items()}, "notes": r.notes, "fixes": [vars(f) for f in r.fixes]}


def demo(out: Path) -> str:
    from .page import page

    d = json.loads((HERE / "example.json").read_text())
    r = audit(Zone(d["zone"]), d["domain"], d["senders"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page(r, json.loads((HERE / "results.json").read_text())))
    return "\n\n".join(["A made-up shop with five senders:", show(r), NOTE, f"Page written to {out}"])


def load_senders(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    got = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(got, dict) or not all(isinstance(v, str) for v in got.values()):
        raise ValueError('the senders file must look like {"Newsletter": "192.0.2.10"}')
    return {k: str(ipaddress.ip_address(v)) for k, v in got.items()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mailsenders", description="See why a company's email fails the SPF check, and which setting to fix.")
    sub = p.add_subparsers(dest="do", required=True)
    a = sub.add_parser("audit", help="walk a domain's SPF record, test its senders and suggest fixes")
    a.add_argument("domain")
    a.add_argument("--senders", help='a JSON file such as {"Newsletter": "192.0.2.10"}')
    c = sub.add_parser("check", help="check one sending address, step by step")
    c.add_argument("domain")
    c.add_argument("ip")
    for x in (a, c):
        x.add_argument("--zone", help="read DNS records from this JSON file, not from the network")
        x.add_argument("--server", help="the name server to ask (default: the one this machine uses)")
        x.add_argument("--json", action="store_true")
    d = sub.add_parser("demo", help="audit a made-up shop and write demo/index.html")
    d.add_argument("--out", default="demo/index.html")
    o = p.parse_args(argv)
    if o.do == "demo":
        print(demo(Path(o.out)))
        return 0
    try:
        if not valid(o.domain) or not o.domain.isascii():
            raise ValueError(f'"{o.domain}" is not a full domain name in plain letters')
        dns = Zone.load(o.zone) if o.zone else Live(o.server)
        if o.do == "audit":
            r = audit(dns, o.domain, load_senders(o.senders))
            print(json.dumps(plain(r), indent=1) if o.json else show(r) + "\n\n" + NOTE)
            return 0 if r.fine else 1
        ip = str(ipaddress.ip_address(o.ip))
    except (OSError, ValueError, AttributeError) as e:
        print(f"mailsenders: {e}", file=sys.stderr)
        return 2
    got = check(dns, ip, f"postmaster@{o.domain}")
    if o.json:
        print(json.dumps({"result": got.result, "reason": got.code, "why": got.why, "lookups": got.lookups, "steps": [vars(s) for s in got.steps]}, indent=1))
    else:
        print("\n".join([f"{MEANS[got.result]} ({got.result}): {got.why}", *(f"  {'  ' * s.depth}{s.term}: {s.outcome}" for s in got.steps), NOTE]))
    return 0 if got.result == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
