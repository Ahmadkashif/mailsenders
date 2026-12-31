import json
import struct
import sys
from pathlib import Path

import pytest

from mailsenders.audit import audit, flat
from mailsenders.check import check
from mailsenders.cli import main
from mailsenders.dns import DnsFail, Zone, answers

ROOT = Path(__file__).parent.parent
EX = json.loads((ROOT / "src/mailsenders/data/example.json").read_text())


def zone(**names):
    return Zone({k.replace("__", ".") + ".example.com" if k != "top" else "example.com": v if isinstance(v, dict) else {"TXT": [v]} for k, v in names.items()})


def ask(z, ip="192.0.2.1"):
    return check(z, ip, "someone@example.com")


# 1. follows the standard

@pytest.mark.parametrize("record,ip,want", [
    ("v=spf1 ip4:192.0.2.0/24 -all", "192.0.2.1", "pass"), ("v=spf1 ip4:192.0.2.0/24 -all", "198.51.100.1", "fail"), ("v=spf1 ~all", "192.0.2.1", "softfail"),
    ("v=spf1", "192.0.2.1", "neutral"), ("v=spf10 -all", "192.0.2.1", "none"), ("v=spf1 ip6:2001:db8::/32 -all", "2001:db8::5", "pass"),
    ("v=spf1 ip4:192.0.2.0/24 -all", "::ffff:192.0.2.1", "pass"), ("v=spf1 ip4:192.0.2.1 ipv4:192.0.2.9 -all", "192.0.2.1", "permerror")])
def test_results(record, ip, want):
    assert ask(zone(top=record), ip).result == want


def test_a_wrong_term_after_a_match_still_breaks_the_record():
    a = ask(zone(top="v=spf1 ip4:192.0.2.1 include: -all"))
    assert (a.result, a.code) == ("permerror", "syntax") and "include" in a.why


def test_dns_failure_is_not_the_same_as_no_record():
    assert ask(zone(top={"fails": True})).result == "temperror" and ask(Zone({})).result == "none"


def test_full_suite():
    if not (ROOT / "data/rfc7208-tests.yml").exists():
        pytest.skip("run scripts/fetch.py first")
    sys.path.insert(0, str(ROOT / "scripts"))
    from score import run, tally
    saved = json.loads((ROOT / "src/mailsenders/data/results.json").read_text())
    assert json.loads(json.dumps(tally(run("all")))) == saved["now"]


# 2. counts nested lookups and names the term

def chain(n):
    return zone(top="v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(n)) + " -all", **{f"s{i}": f"v=spf1 ip4:198.51.100.{i} -all" for i in range(n)})


def test_ten_is_fine_and_eleven_is_not():
    assert audit(chain(10), "example.com", {}).fine
    r = audit(chain(11), "example.com", {})
    assert not r.fine and r.breaker.term == "include:s10.example.com"
    assert ask(chain(10), "198.51.100.9").result == "pass" and ask(chain(11), "198.51.100.10").code == "too-many-lookups"


def test_the_breaking_term_can_sit_in_another_companys_record():
    r = audit(Zone(EX["zone"]), "example.com", EX["senders"])
    assert r.lookups == 12 and r.breaker.domain == "helpdesk.example.net"
    assert [a.result for _, a in r.senders.values()] == ["pass", "pass", "permerror", "permerror", "permerror"]


def test_walk_and_check_count_the_same():
    z = Zone(EX["zone"] | {"example.com": {"TXT": ["v=spf1 include:_spf.office.example.net include:survey.example.net -all"]}})
    assert audit(z, "example.com", {}).lookups == ask(z, "203.0.113.250").lookups == 6


def test_a_loop_ends():
    r = audit(zone(top="v=spf1 include:b.example.com -all", b="v=spf1 include:example.com -all"), "example.com", {"Shop": "192.0.2.1"})
    assert not r.fine and any("back to itself" in n for n in r.notes) and r.senders["Shop"][1].code == "too-many-lookups"


# 3. fixes are tested

def test_the_last_fix_lets_everyone_in():
    r = audit(Zone(EX["zone"]), "example.com", EX["senders"])
    end = Zone(EX["zone"] | {"example.com": {"TXT": [r.fixes[-1].record]}})
    again = audit(end, "example.com", EX["senders"])
    assert again.fine and again.lookups == r.fixes[-1].lookups == 10
    assert ask(end, "203.0.113.250").result == "fail"


def test_an_include_a_sender_needs_is_never_removed():
    r = audit(chain(12), "example.com", {"Shop": "198.51.100.11"})
    assert r.fixes and all("include:s11.example.com" in f.record for f in r.fixes) and r.fixes[-1].lookups == 10 and r.fixes[-1].passing == ["Shop"]


def test_no_include_is_removed_without_a_list_of_senders():
    assert audit(chain(11), "example.com", {}).fixes == []


def test_missing_include_and_two_records():
    r = audit(zone(top="v=spf1 include:gone.example.com ip4:192.0.2.1 -all"), "example.com", {"Shop": "192.0.2.1"})
    assert r.senders["Shop"][1].code == "missing-target" and r.fixes[-1].record == "v=spf1 ip4:192.0.2.1 -all" and r.fixes[-1].passing == ["Shop"]
    r = audit(zone(top={"TXT": ["v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.2 ~all"]}), "example.com", {"Shop": "192.0.2.1"})
    assert not r.fine and r.fixes[0].record == "v=spf1 ip4:192.0.2.1 ip4:192.0.2.2 ~all" and r.fixes[0].passing == ["Shop"]


def test_open_door_and_dead_terms_are_noted():
    r = audit(zone(top="v=spf1 +all ip4:192.0.2.1"), "example.com", {})
    assert not r.fine and any("anyone" in n for n in r.notes) and any("never read" in n for n in r.notes)


# 4. works in a build check

def test_exit_codes(tmp_path, capsys):
    args = ["audit", "example.com", "--zone", str(ROOT / "examples/zone.json"), "--senders", str(ROOT / "examples/senders.json"), "--json"]
    assert main(args) == 1
    got = json.loads(capsys.readouterr().out)
    assert got["over_at"]["in_record_of"] == "helpdesk.example.net" and got["senders"]["Invoices"]["result"] == "permerror"
    good = tmp_path / "z.json"
    good.write_text(json.dumps({"example.com": {"TXT": ["v=spf1 ip4:192.0.2.1 -all"]}}))
    assert main(["audit", "example.com", "--zone", str(good)]) == 0 and main(["check", "example.com", "192.0.2.1", "--zone", str(good)]) == 0
    assert main(["check", "example.com", "not-an-ip", "--zone", str(good)]) == 2 and main(["audit", "localhost", "--zone", str(good)]) == 2
    good.write_text("[1]")
    assert main(["audit", "example.com", "--zone", str(good)]) == 2


# 5. reads raw DNS answers

def reply(kind, data, flags=0x8180):
    return struct.pack(">6H", 7, flags, 1, 1, 0, 0) + b"\x07example\x03com\0" + struct.pack(">2H", kind, 1) + b"\xc0\x0c" + struct.pack(">2HIH", kind, 1, 60, len(data)) + data


def test_raw_answers():
    assert answers(reply(16, b"\x07v=spf1 \x04-all"), "TXT") == ["v=spf1 -all"]  # two pieces join with no space
    assert answers(reply(15, b"\0\x0a\x02mx\xc0\x0c"), "MX") == ["mx.example.com"] and answers(reply(15, b"\0\0\0"), "MX") == []
    assert answers(reply(1, b"", 0x8183), "A") == []
    with pytest.raises(DnsFail):
        answers(reply(1, b"", 0x8182), "A")


# 6. demo

def test_demo(tmp_path, capsys):
    out = tmp_path / "index.html"
    assert main(["demo", "--out", str(out)]) == 0
    html = out.read_text()
    assert "Lookup 11" in html and "made up" in html and "http" not in html and "SPF only" in capsys.readouterr().out
    assert len([n for _, n in flat(audit(Zone(EX["zone"]), "example.com", {}).nodes) if n.at]) == html.count("<small>")
