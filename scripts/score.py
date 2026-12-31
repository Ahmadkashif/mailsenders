"""Run the RFC 7208 test suite: python scripts/score.py design|final|all [show]"""
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

sys.path[:0] = ["src"]
from mailsenders.check import check
from mailsenders.dns import DnsFail, Zone

SUITE = Path(__file__).parent.parent / "data/rfc7208-tests.yml"


class SuiteZone(Zone):
    """The suite's own way of writing records: SPF entries also count as TXT, unless TXT is given."""

    def __init__(self, data):
        self.records, self.bad = {}, {}
        for name, items in data.items():
            here = self.records.setdefault(str(name).lower().rstrip("."), {})
            for item in items or []:
                if item == "TIMEOUT":
                    self.bad.setdefault(str(name).lower().rstrip("."), set()).add("rest")
                    continue
                for kind, value in item.items():
                    if value == "TIMEOUT":
                        self.bad.setdefault(str(name).lower().rstrip("."), set()).add(kind)
                    elif kind == "CNAME":
                        here["CNAME"] = value
                    elif value == "NONE":
                        here.setdefault(kind, [])
                    else:
                        value = "".join(value) if kind in ("TXT", "SPF") and isinstance(value, list) else value[1] if kind == "MX" else value
                        here.setdefault(kind, []).append(value)
            if "SPF" in here and "TXT" not in here:
                here["TXT"] = here["SPF"]

    def query(self, name, kind):
        key = name.lower().rstrip(".")
        here, bad = self.records.get(key, {}), self.bad.get(key, set())
        if kind in bad or "rest" in bad and not here.get(kind):  # "TXT: NONE" only stops the copy from SPF
            raise DnsFail("timeout")
        return super().query(name, kind)


def cases():
    out = []
    for part in yaml.safe_load_all(SUITE.read_text(encoding="utf-8")):
        zone = SuiteZone(part["zonedata"])
        for name, t in part["tests"].items():
            out.append({"part": part["description"], "name": name, "zone": zone, "host": str(t["host"]), "sender": t.get("mailfrom") or "", "helo": str(t.get("helo") or ""), "say": t.get("explanation"),
                        "want": t["result"] if isinstance(t["result"], list) else [t["result"]], "spec": t.get("spec"), "about": (t.get("description") or "") + " " + (t.get("comment") or ""),
                        "side": "final" if int(hashlib.sha256((part["description"] + name).encode()).hexdigest(), 16) % 100 < 40 else "design"})
    return out


def simple(c):
    """The simple rule: read the top record only, and count its lookups."""
    import ipaddress
    domain = (c["sender"] or c["helo"]).rpartition("@")[2]
    try:
        r = [t for t in c["zone"].query(domain, "TXT") if t.lower().split(" ")[0] == "v=spf1"]
    except DnsFail:
        return "temperror"
    if len(r) != 1:
        return "permerror" if r else "none"
    ip = ipaddress.ip_address(c["host"])
    words = r[0].split()[1:]
    if sum(bool(re.match(r"[+?~-]?(include:|a\b|mx\b|ptr\b|exists:)|redirect=", w, re.I)) for w in words) > 10:
        return "permerror"
    for w in words:
        m = re.fullmatch(r"([+?~-]?)(all|ip4|ip6|a|mx)(?::([^/]+))?(?:/(\d+))?(?://(\d+))?", w, re.I)
        if not m:
            if re.match(r"[+?~-]?(include|exists|ptr)\b|[a-z][\w.-]*=", w, re.I):
                continue
            return "permerror"
        got = {"+": "pass", "": "pass", "-": "fail", "~": "softfail", "?": "neutral"}[m[1]]
        kind, name = m[2].lower(), m[3] or domain
        try:
            if kind == "all":
                return got
            if kind in ("ip4", "ip6"):
                found, size = [name], m[4]
            else:
                rr = "A" if ip.version == 4 else "AAAA"
                found = c["zone"].query(name, rr) if kind == "a" else [a for h in c["zone"].query(name, "MX") for a in c["zone"].query(h, rr)]
                size = m[4] if ip.version == 4 else m[5]
            if any(ip in ipaddress.ip_network(f"{a}/{size}" if size else a, strict=False) for a in found):
                return got
        except DnsFail:
            return "temperror"
        except ValueError:
            return "permerror"
    return "neutral"


def run(side):
    out = []
    for c in cases():
        if side in ("all", c["side"]):
            try:
                a = check(c["zone"], c["host"], c["sender"], c["helo"])
                got, code, why, said = a.result, a.code, a.why, a.explanation or "DEFAULT"
            except Exception as e:  # a crash counts as wrong
                got, code, why, said = "crash", "crash", repr(e), ""
            ok_text = "fail" not in c["want"] or not c["say"] or got != "fail" or said == c["say"]
            out.append(c | {"got": got, "code": code, "why": why, "said": said, "ok": got in c["want"], "text_ok": ok_text, "simple": simple(c)})
    return out


def tally(R):
    limit = [r for r in R if r["want"] == ["permerror"] and str(r["spec"]).startswith("4.6.4")]
    return {"cases": len(R), "right": sum(r["ok"] for r in R), "right_with_text": sum(r["ok"] and r["text_ok"] for r in R), "simple_right": sum(r["simple"] in r["want"] for r in R),
            "limit_cases": len(limit), "limit_named": sum(r["code"].startswith("too-many") for r in limit), "by_part": {p: [sum(r["ok"] for r in R if r["part"] == p), sum(r["simple"] in r["want"] for r in R if r["part"] == p), n] for p, n in Counter(r["part"] for r in R).items()}}


if __name__ == "__main__":
    R = run(sys.argv[1])
    if "save" in sys.argv:
        out = Path(__file__).parent.parent / "src/mailsenders/data/results.json"
        out.write_text(json.dumps({"first_run": json.loads(out.read_text())["first_run"], "now": tally(R)}, indent=1) + "\n")
    print(json.dumps(tally(R)))
    if "show" in sys.argv:
        for r in R:
            if not r["ok"] or not r["text_ok"]:
                d = (r["sender"] or r["helo"]).rpartition("@")[2]
                print(f"\n{r['part']} / {r['name']} spec {r['spec']} want {r['want']} {r['say'] or ''} got {r['got']} [{r['why']}] {r['said']}\n   {r['about'][:260].strip()}\n   {r['host']} {r['sender']} {r['helo']} {r['zone'].records.get(d.lower())}")
