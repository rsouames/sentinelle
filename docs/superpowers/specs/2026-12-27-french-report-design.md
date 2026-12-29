# French report

## Why

Clients are served remotely: they receive the report by e-mail, without anyone to explain it. The
secretary must understand it alone, then forward it to the IT provider, who makes the corrections.
It must read like a letter from a person, not like the output of a tool.

## Approaches

| Approach | For | Against |
|---|---|---|
| **Typst (chosen)** | good typography, French hyphenation, one Python package | its own small layout language |
| Word draft, edited by hand | every sentence can be reworded | manual work for each report |
| HTML to PDF (WeasyPrint) | familiar HTML and CSS | needs system libraries on each machine |

## The command

`sentinelle report ORG --output FILE [--intro FILE] [--since DATE]`

- Reads the saved history. It contacts no server, so the report shows what was last checked, with
  the date of that run. No saved run: an error that says to use `run` first.
- `--intro`: plain text file with the opening paragraph for this letter. Without it, the letter goes
  straight to the findings. Given each time, so that last month's introduction is never sent again.
- `--since`: date of the previous report. Adds "Depuis le dernier rapport": what is fixed and what
  is new. Sentinelle cannot know which report was really sent, so the operator says it.
- Never overwrites an existing file. The PDF is readable only by its owner.
- The sender's name and contact lines are in `report.yaml`, in the configuration directory.
- Sending the e-mail stays manual.

## Page 1: the letter

1. Sender, date, recipient, subject, "Bonjour,", introduction.
2. "Depuis le dernier rapport", with `--since` only.
3. "À corriger en premier": critical and high findings.
4. "À prévoir ensuite": medium findings.
5. "Ce qui est en ordre": one sentence for each area without a problem.
6. "Ce que nous n'avons pas pu vérifier", if any. Never presented as in order.
7. A sentence inviting the reader to forward the document, and the signature.

Empty sections are left out. The same problem on several addresses is one paragraph, which names them
when other addresses are fine. A problem whose check fails now stays, with the date it was last seen. Low and info
findings are only in the notes. The letter may continue on a second page rather than hide a problem.

## Next pages: notes for the provider

For each finding, in the order of the letter, then the minor ones: address, title, "Constaté" (what
was seen) and "À faire" (the catalogue's `fix`).

## Look

- EB Garamond (OFL licence), shipped with the package, black on white, A4. System fonts are ignored,
  so that every machine gives the same PDF.
- No score, coloured badge, icon, box or chart. No NIST categories: nobody has verified the mapping.
- French typography: non-breaking spaces before « : ; ? ! », curved apostrophes.
- Technical values (records, headers) are never hyphenated or altered, since they will be copied.

## Text that comes from servers

- Passed to Typst as JSON data and shown as strings, never as Typst code. The template is constant.
- Goes through `printable`, is cut at 300 characters, and wraps: a sample showed that a long value
  without spaces otherwise runs off the page.
- Typst can only read its own template folder, and downloads no package.

## New texts to write

- `observed` for each catalogue entry: the "Constaté" sentence, filled from the evidence.
- One "in order" sentence and one name (for "not checked") for each check.
- French for the reasons that the checks record in English. An unknown one is quoted as it is.

## Not included

HTML version, sending e-mail, other languages, a Word version.

## Tests

Sections and grouping are plain Python, tested without Typst. The PDF is then built for: no finding,
every catalogue entry at once, failed checks, hostile and very long values, missing evidence.
