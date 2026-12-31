"""The demo page: ten postage stamps are allowed, and each DNS lookup uses one."""
from html import escape

from .audit import Report, flat
from .check import LIMIT

CSS = """
*{box-sizing:border-box}body{margin:0;background:#fff;color:#1b2440;font:17px/1.6 'Fira Sans','Open Sans','Noto Sans','DejaVu Sans',sans-serif}
.air{height:16px;background:repeating-linear-gradient(115deg,#c8323c 0 26px,#fff 26px 44px,#2c4fa3 44px 70px,#fff 70px 88px)}
main{max-width:1000px;margin:auto;padding:44px 22px 70px}h1{font-size:clamp(31px,5.6vw,52px);line-height:1.1;margin:0 0 16px;max-width:18ch;letter-spacing:-.015em}h2{font-size:27px;line-height:1.25;margin:58px 0 10px}p{margin:0 0 16px;max-width:66ch}
.stamps{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:22px 0 12px}
.stamp{min-height:112px;padding:12px;background:#e8eefb;border:3px dotted #fff;outline:3px solid #e8eefb;overflow-wrap:anywhere;font-size:14.5px;line-height:1.35}.stamp b{display:block;font-size:30px;line-height:1.1;color:#2c4fa3}.stamp.no{background:#fbe3e3;outline-color:#fbe3e3}.stamp.no b{color:#c8323c}.stamp.empty{background:#f5f6f8;outline-color:#f5f6f8;color:#6b7286}.stamp.empty b{color:#a5abba}.stamp small{display:block;font-size:13px;color:#4c5672;margin-top:4px}
code{font:14.5px/1.55 'Fira Mono','DejaVu Sans Mono',monospace;overflow-wrap:anywhere}.rec{display:block;background:#f3f5fa;padding:14px 16px;margin:0 0 18px}
table{border-collapse:collapse;width:100%;margin:10px 0 18px}td,th{text-align:left;padding:10px 14px 10px 0;border-bottom:1px solid #cdd4e4;vertical-align:top}th{font-size:15px}.good{color:#1c6b3c;font-weight:700}.bad{color:#b3222d;font-weight:700}.num td:nth-child(n+2),.num th:nth-child(n+2){text-align:right}.num{max-width:680px}
ol{padding-left:24px;max-width:70ch}li{margin:0 0 14px}li span{display:block;color:#1c6b3c;font-weight:700}.small{font-size:15px;color:#4c5672}
@media(max-width:640px){.stamps{grid-template-columns:repeat(2,minmax(0,1fr))}.stamp{min-height:96px}td,th{padding-right:10px}}
"""


def page(r: Report, m: dict) -> str:
    used = [n for _, n in flat(r.nodes) if n.at]
    stamps = "".join(f'<div class="stamp{" no" if n.at > LIMIT else ""}"><b>{n.at}</b>{escape(n.term)}<small>{"in " + escape(n.domain) if n.domain != r.domain else ""}</small></div>' for n in used)
    word = {"pass": '<span class="good">Trusted</span>', "permerror": '<span class="bad">Not trusted</span>', "fail": '<span class="bad">Treated as fake</span>'}
    before = "".join(f"<tr><td>{escape(n)}</td><td>{word.get(a.result, a.result)}</td><td>{'Let in by ' + '<code>' + escape(a.why.split(chr(34))[1]) + '</code>' if a.result == 'pass' else 'The check stops at lookup 11, before it reaches this sender' if a.code == 'too-many-lookups' else escape(a.why)}</td></tr>" for n, (_, a) in r.senders.items())
    steps = "".join(f"<li>{escape(f.what)} <span>Now {f.lookups} lookups, and {len(f.passing)} of {len(r.senders)} senders are trusted.</span></li>" for f in r.fixes)
    first, now = m["first_run"], m["now"]
    pc = lambda a, b: f"{a} of {b} ({100 * a / b:.0f}%)"
    b = r.breaker
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>mailsenders: why your email looks fake</title><style>{CSS}</style><div class="air"></div><main>
<h1>Why does this shop's email look fake?</h1>
<p>A company publishes a list of who may send its email, called an SPF record. A mail system that checks the list may make only {LIMIT} DNS lookups. After that the record counts as broken, and the senders it has not reached yet are not trusted.</p>
<p>This made-up shop needs {r.lookups}:</p>
<code class="rec">{escape(r.record or '')}</code>
<div class="stamps">{stamps}</div>
<p>Lookup 11 is <code>{escape(b.term)}</code>, inside the record of <code>{escape(b.domain)}</code>. The shop never wrote that line. Its help desk service did.</p>
<h2>Who gets through</h2><table><tr><th>Sender</th><th>Result</th><th>Why</th></tr>{before}</table>
<h2>What to change</h2><p>Each step was tested before it was suggested.</p><ol>{steps}</ol>
<p>The record after all steps:</p><code class="rec">{escape(r.fixes[-1].record)}</code>
<h2>Does it follow the rules correctly?</h2>
<p>The SPF standard, RFC 7208, has a public test suite of {now['cases']} cases with known answers.</p>
<table class="num"><tr><th></th><th>Right</th></tr><tr><td>Reading only the shop's own record</td><td>{pc(now['simple_right'], now['cases'])}</td></tr><tr><td>mailsenders, first run</td><td>{pc(first['right'], first['cases'])}</td></tr><tr><td>mailsenders now</td><td><strong>{pc(now['right'], now['cases'])}</strong></td></tr></table>
<p class="small">The two misses on the first run came from how the test program read the suite, not from the checker. One more case had the right result but its message used small letters where the suite wants capitals, and that was fixed. Mail systems also look at DKIM, DMARC and their own rules, which this tool does not check. No language model runs here. All domains, addresses and senders on this page are made up.</p>
</main></html>"""
