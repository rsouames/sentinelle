# sentinelle

Checks, from the outside, the public security posture of small Swiss organisations (communes,
small electricity grid operators, water utilities). Findings are explained in plain French for
non-technical readers, with a technical fix for their IT provider.

**Status: early development.** Only the features listed under "What it checks today" exist.

## What it checks today

For each domain, using DNS lookups and one HTTPS GET (the MTA-STS policy file), and for each
website, using TLS handshakes and HTTPS GETs of the front page:

| Area | Checks |
|---|---|
| SPF | presence, syntax, broken includes, DNS lookup count, `all` qualifier, ranges so wide that they authorise much of the internet |
| DMARC | presence, validity, policy, `pct`, `sp`, `rua`, inheritance from the parent domain |
| DKIM | key size, for a short list of common selectors |
| Transport | MTA-STS record and policy file, TLS-RPT record |
| DNS | MX, DNSSEC signature of the zone |
| Certificate | expired or about to, wrong name, untrusted or incomplete chain |
| TLS version | servers that support nothing newer than TLS 1.1 |
| HTTPS only | HSTS presence and duration |
| Page headers | CSP that restricts scripts, framing, `nosniff`, referrer policy |

The websites are the `web_hosts` of the organisation. If there are none, each domain and its `www`
name are checked, when they have an address. List the `web_hosts` if a domain has an address but no
website: otherwise every run reports it as "not checked".

## Planned

Alert email, and port exposure checks for clients who signed a consent.

## What changed since last time

Each `run` is saved and compared with the past. It prints the changes first, then every finding:

- Each check is compared with its own last success. A check that fails changes nothing: its problems
  stay open until it succeeds again and no longer finds them.
- `REPLACED` means that a problem is gone but that the same check found one at least as serious.
- The first success of a check is a starting point: its findings are not called new.
- Runs are deleted after two years, except those that the next comparison needs.
- Organisations are recognised by their `slug`. Changing it starts a new history.

## The report

`sentinelle report` makes a French PDF from the last saved run, without contacting any server: a
letter for the client, then notes that it can forward to its IT provider.

- The letter has the critical, high and medium problems, what is in order, and what could not be
  checked. The notes have every finding, with what was seen and what to change.
- `--intro` is a text file with your opening paragraphs for this letter.
- `--since` is the date of your previous report. The letter then says what was fixed and what is
  new. The minor changes are left out.
- A problem found earlier stays in the report when its check fails, with the date it was last seen.
- An existing file is never replaced. You send the PDF yourself.

The texts are in [`catalog.yaml`](src/sentinelle/data/catalog.yaml),
[`checks.yaml`](src/sentinelle/data/checks.yaml) and
[`letter.typ`](src/sentinelle/data/letter.typ). The font is EB Garamond, under the
[SIL Open Font License](src/sentinelle/data/fonts/OFL.txt).

## What it does not do

- It is not a penetration test or a vulnerability scan, and a clean result is not a proof of
  security. It only sees what is public.
- It never logs in, guesses passwords, fuzzes or exploits anything.
- DKIM selectors cannot be listed from the outside. "Not found" means "not verifiable", not
  "missing".
- The DNSSEC check validates the zone against its DS record. It does not validate the chain above
  (TLD and root).
- A server that accepts both old and current TLS versions is not detected: finding out requires
  offering it only the old ones, which is more than an ordinary connection.
- Only the front page and one address of each website are checked. The quality of a CSP is not
  assessed. A page that redirects to a site that is not listed, or to `http://`, is "not checked".
- The mapping to NIST CSF 2.0 categories is a draft that nobody has verified.

## Legal rules, enforced in code

1. Checks are passive by default: DNS, public certificates, ordinary HTTPS GET requests.
2. Port checks require a consent record with a signatory, dates and explicit IP addresses.
   [`ScopeGuard`](src/sentinelle/consent.py) refuses everything else, and the
   [tests](tests/unit/test_consent.py) cover each reason to refuse. The port checks themselves are
   not implemented yet.
3. The test suite cannot reach the network: sockets are disabled.

A client can only consent for systems it operates, not for those of its web or mail host.

## Hostile servers and records

The systems being checked are not trusted:

- HTTPS requests and TLS handshakes only go to public addresses and have 20 seconds in total.
  Compressed replies are refused. Redirects are only followed between the checked websites. Proxy settings (`HTTPS_PROXY`) are ignored, because a proxy would bypass these limits.
- The DNS lookups of one check stop after about a minute.
- Control characters are printed as escapes, so a DNS record cannot forge the output.
- Configuration files with repeated keys or YAML aliases are refused.
- In the history, every value is a bound SQL parameter and every SQL text is a constant. A test
  reads the source to enforce it.
- In the report, text from servers is given to the typesetter as data, never as code. Long values
  are cut at 300 characters.

## Usage

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run sentinelle run --config-dir /etc/sentinelle             # all organisations
uv run sentinelle run --org commune-exemple                    # only one
uv run sentinelle run --no-save                                # compare, but do not keep
uv run sentinelle history commune-exemple                      # past runs
uv run sentinelle report commune-exemple --output rapport.pdf --intro intro.txt --since 2026-11-27
uv run sentinelle check-consent commune-exemple --config-dir examples
```

The last command reports a refusal: the example uses a documentation address (203.0.113.10), which
is not a public one.

The configuration directory holds `orgs.yaml`, `report.yaml` (your name and contact details, for the
report) and `consents/*.yaml`; see [`examples/`](examples/).
It contains client data, so keep it out of this repository.

The results are kept in `history.sqlite3`, in the data directory. Only its owner can read it. The
account that runs `sentinelle` must be able to write there.

| Variable | Purpose | Default |
|---|---|---|
| `SENTINELLE_CONFIG_DIR` | configuration directory | `/etc/sentinelle` |
| `SENTINELLE_DATA_DIR` | directory for past results | `/var/lib/sentinelle` |
| `SENTINELLE_NAMESERVERS` | comma-separated DNS resolver addresses; must support DNSSEC | system resolvers |

## Development

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```
