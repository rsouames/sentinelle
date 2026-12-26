# TLS and HTTP header checks

## Why

The passive checks cover e-mail and DNS but not the website, which is what residents see. The run
history and the report should be designed around the complete set of findings.

## Constraints

- Legal rule 1: DNS, public certificates, ordinary HTTPS GET requests. Nothing else without consent.
- Servers are hostile: public addresses only, 20 seconds per connection, bounded sizes.
- "Could not check" is never reported as "no problem".

## Approaches, measured on 2026-12-26 against local servers

**Old TLS versions**

| Approach | Only 1.0 or 1.1 | Old and new | Connections |
|---|---|---|---|
| Python's default client | missed | missed | 1 |
| **A. One handshake that also offers old versions** | found | missed | 1 |
| B. One probe per old version, for everyone | found | found | 3 |
| C. Same as B, with consent only | found | found with consent | 1 or 3 |

A is used. B would break legal rule 1. C needs a new kind of consent and can be added later. A needs
OpenSSL security level 0: at the default level, the handshake with an old server fails.

**Certificates** (12 cases: expired, wrong name, incomplete chain, combinations...)

| Approach | Correct | Connections, good site |
|---|---|---|
| **Verify; connect again without verification only after a failure** | 12 | 1 |
| One unverified connection, private Python API, offline verifier | 12 | 1 |
| Existing HTTP client: OpenSSL reports only the first problem | 8 | 1 |
| Always two connections | 12 | 2 |

**`<meta>` tags:** `html.parser` needs at most 0.02 s for a hostile 64 KB page and ignores comments.
A regular expression needed 1.9 s and did not.

`sslyze` was not measured: it probes far more than legal rule 1 allows.

## Design

- **Sites:** `web_hosts`; if empty, each domain and its `www` name, when they have an address.
- **`web.tls`:** expired, expires soon, wrong name, untrusted chain, TLS older than 1.2.
  "Soon" is 21 days or a quarter of the lifetime, whichever is shorter: certificates valid for 45
  days are normally renewed with about 15 days left.
- **`web.hsts`:** read from the first response of each site, even if it redirects.
- **`web.headers`:** script policy (CSP), framing, `nosniff`, referrer policy, read from the page
  reached after at most three redirects between the checked sites. If the page belongs to another
  checked site, that site reports the findings.
- An error page, a redirect to another site or to `http://`, or no answer: "not checked".

## Limits

- A server that accepts both old and new TLS versions is not detected.
- The quality of a CSP is not assessed, only whether it restricts scripts.
- Only the front page, and one address per site, are checked.
