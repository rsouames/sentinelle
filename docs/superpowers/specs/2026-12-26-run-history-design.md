# Run history and comparison

## Why

The report and the alert e-mail must say what changed, not repeat the same list. Each run is saved
and compared with what was known before.

## Approaches

| Approach | For | Against |
|---|---|---|
| **SQLite file** | a run is saved whole or not at all; easy to query; in the standard library | not readable in a text editor |
| One JSON file per run | readable | finding the last successful check means reading many files |
| Latest state only | smallest | no trends for the report |

## Comparison

- Each check of each target is compared with **its own last success**, not with the last run.
  Otherwise "found, not checked, gone" would never be reported as fixed.
- **Fixed** means checked and gone. If the same check now finds something at least as serious, the
  old problem is **replaced**: "expires soon" is not fixed when the certificate has expired.
- A failed check changes nothing: its problems stay open.
- The first success of a check is a starting point; its findings are not "new".
- A target that was in the previous run and is not in this one is "no longer checked", once.

## Storage

- `history.sqlite3` in `/var/lib/sentinelle` (`--data-dir`, `SENTINELLE_DATA_DIR`), readable only by
  its owner. `--no-save` compares without writing.
- Runs are deleted after two years, except those that the next comparison needs.
- Organisations are identified by their slug: a new slug starts a new history.

## SQL injection

Domain names, DNS records and error messages come from servers that are not trusted.

- Every value is a bound parameter. SQL texts are constants: a test reads the source and refuses
  anything else, and ruff's S608 refuses SQL built from strings.
- Evidence is stored as JSON, never as a format that can run code when it is read.
- Stored text is printed through `printable`, like fresh results.
