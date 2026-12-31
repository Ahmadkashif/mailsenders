# Spec

**User:** a person at a small company who looks after its email, and whose newsletters or invoices land in spam.

**What it does:** follows the domain's SPF record step by step, counts DNS lookups against the limit of ten, names the term that goes over, and tests a new record before suggesting it.

## Criteria

1. It gives the result that the RFC 7208 test suite expects, and more often than reading the top record only.
2. It counts lookups inside other companies' records, and names the exact term that is lookup eleven and whose record holds it.
3. Every suggested record is tested first. An include that a listed sender needs is never removed, and no include is removed without a list of senders.
4. It ends with code 0 when all is well, 1 when there is a problem and 2 when it cannot run, so a build check can use it.
5. It reads real DNS answers with no outside library, and does not mistake a DNS failure for a missing record.
6. The demo works offline and writes one page.

## Out of scope

DKIM, DMARC, spam scores, block lists, sending mail, and changing DNS records.
