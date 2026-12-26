# sentinelle

Checks, from the outside, the public security posture of small Swiss organisations (communes,
small electricity grid operators, water utilities). Findings are explained in plain French for
non-technical readers, with a technical fix for their IT provider.

**Status: early development.** Only the features listed under "What it checks today" exist.

## What it checks today

For each domain, using DNS lookups and one HTTPS GET (the MTA-STS policy file):

| Area | Checks |
|---|---|
| SPF | presence, syntax, broken includes, DNS lookup count, `all` qualifier, ranges so wide that they authorise much of the internet |
| DMARC | presence, validity, policy, `pct`, `sp`, `rua`, inheritance from the parent domain |
| DKIM | key size, for a short list of common selectors |
| Transport | MTA-STS record and policy file, TLS-RPT record |
| DNS | MX, DNSSEC signature of the zone |

## Planned

TLS certificates and protocols, HTTP headers, run history with diff, French HTML/PDF report,
alert email, and port exposure checks for clients who signed a consent.

## What it does not do

- It is not a penetration test or a vulnerability scan, and a clean result is not a proof of
  security. It only sees what is public.
- It never logs in, guesses passwords, fuzzes or exploits anything.
- DKIM selectors cannot be listed from the outside. "Not found" means "not verifiable", not
  "missing".
- The DNSSEC check validates the zone against its DS record. It does not validate the chain above
  (TLD and root).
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

- HTTPS requests only go to public addresses, have 20 seconds in total and refuse compressed
  replies. Proxy settings (`HTTPS_PROXY`) are ignored, because a proxy would bypass these limits.
- The DNS lookups of one check stop after about a minute.
- Control characters are printed as escapes, so a DNS record cannot forge the output.
- Configuration files with repeated keys or YAML aliases are refused.

## Usage

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run sentinelle run --config-dir /etc/sentinelle             # all organisations
uv run sentinelle run --org commune-exemple                    # only one
uv run sentinelle check-consent commune-exemple --config-dir examples
```

The last command reports a refusal: the example uses a documentation address (203.0.113.10), which
is not a public one.

The configuration directory holds `orgs.yaml` and `consents/*.yaml`; see [`examples/`](examples/).
It contains client data, so keep it out of this repository.

| Variable | Purpose | Default |
|---|---|---|
| `SENTINELLE_CONFIG_DIR` | configuration directory | `/etc/sentinelle` |
| `SENTINELLE_NAMESERVERS` | comma-separated DNS resolver addresses; must support DNSSEC | system resolvers |

## Development

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```
