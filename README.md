# mailsenders

A company's newsletters and invoices can be treated as fake because its SPF record, the public list of who may send its email, needs more than ten DNS lookups. The lookup that breaks it is often hidden inside another company's record, so this tool follows every step, names the one that goes over, and tests a new record before suggesting it.

![The demo page](demo/screenshot.png)

## Quick start

```
uv run mailsenders demo
uv run mailsenders audit example.com --zone examples/zone.json --senders examples/senders.json
uv run mailsenders audit your-domain.com --senders senders.json
uv run mailsenders check your-domain.com 192.0.2.10
```

The first two work offline on a made-up shop. The last two ask your name server. `senders.json` is a list you write, such as `{"Newsletter": "192.0.2.10"}`.

`audit` ends with code 0 when all is well, 1 when there is a problem and 2 when it cannot run, so it can stop a build. Add `--json` for output that a program can read.

## How it works

1. It reads the record and checks the wording of every term, as RFC 7208 asks.
2. It walks through all terms, also inside included records, and numbers each lookup.
3. It checks each sender you list, the way a mail system would.
4. It tries changes in order of safety: remove an include that points to nothing, replace `a` or `mx` with addresses, remove an include that no listed sender uses, add a missing sender. Each new record is tested before it is shown.

No model is used. Everything is fixed rules.

## Measured results

On the public RFC 7208 test suite (203 cases):

| | Right result |
|---|---|
| Simple rule: read the top record only | 120 (59%) |
| mailsenders, first run | 201 (99%) |
| mailsenders now | 203 (100%) |

- The checker was written from the standard. About 12 cases had been seen before, to learn the file format.
- The two misses on the first run came from how `scripts/score.py` read the suite, not from the checker. The same mistake cost the simple rule two cases, so it went from 118 to 120.
- One more case had the right result but the wrong letter case in its message. That was a mistake in the checker, and it was fixed after seeing the case.
- All 6 cases about the lookup limits that should break were blamed on a limit.
- A score of 100% after fixes shows that it follows the suite. It says nothing about how often real companies have this problem. That was not measured.

To repeat: `uv run python scripts/fetch.py`, then `uv run python scripts/score.py all`.

## Limits

- **It covers SPF only.** Mail systems also look at DKIM, DMARC and their own rules. An SPF pass does not mean that mail reaches the inbox.
- Free web checkers and the pyspf library already check SPF. pyspf is the long-standing one, and its project hosts the test suite. What this adds is the plain explanation, the tested fixes and the exit code. It was not compared with them.
- The suggested fixes were tested on made-up records only.
- Replacing `a` or `mx` with addresses saves lookups, but the record must be edited whenever the addresses change.
- An include that no listed sender uses may still be needed by a sender you forgot. Check before removing it.
- Without a list of senders, it does not warn about the separate limit of two empty lookups.
- An include that depends on the sender (a macro) counts as one lookup, and what is inside is not counted by `audit`.

## Data sources

See [DATA_LICENSES.md](DATA_LICENSES.md). The test suite is not in this repo. The licence of this code is MIT.
