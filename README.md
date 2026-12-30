# fedramp-lint

Check FedRAMP 20x machine-readable package files before you submit them, and get
findings you can act on: the file, line and field, what is wrong in plain English, and
the FedRAMP rule behind it.

FedRAMP 20x packages are JSON documents described by FedRAMP's published
[schemas](https://github.com/FedRAMP/schemas) and
[Consolidated Rules](https://github.com/FedRAMP/rules). A schema validator tells you
that `/keySecurityIndicators/2/ksiId` failed. It can't tell you that `KSI-IAM-APN` is
a typo for `KSI-IAM-APM`, that a Class A record is missing one of the three required
KSIs, or that a parser will silently drop one of two `ksiTests` keys. This does.

It runs offline against bundled copies of FedRAMP's data, depends only on
`jsonschema`, and fits into CI with exit codes and SARIF output.

## Quick start

Requires Python 3.11 or newer. Install it from PyPI:

```console
$ pipx install fedramp-lint
$ fedramp-lint path/to/package/
```

Point it at files or directories. In a directory it lints every `*.json` file it
recognizes as a FedRAMP document and skips the rest.

```console
$ fedramp-lint examples/broken/security-decision-record.json --class A
examples/broken/security-decision-record.json:5:20: error: metadata.lastUpdated: 2062-11-30T16:20:00Z is in the future. [future-date]
examples/broken/security-decision-record.json:11:34: error: fedRampRequirements[0].frrImplementationStatus: Requirement Implementation Status "implemented" is not an allowed value. Did you mean "Implemented"? [schema]
examples/broken/security-decision-record.json:19:29: warning: fedRampRequirements[1].frrImplementation[0]: Text still contains the placeholder "TODO". [placeholder-text]
examples/broken/security-decision-record.json:22:28: error: keySecurityIndicators: Missing 1 of the 3 KSIs required for Class A: KSI-CNA-RNT. [ksi-coverage]
examples/broken/security-decision-record.json:22:28: error: keySecurityIndicators: Class A records must also address at least 5 optional KSIs of the provider's choice (FRC-CLA-KSI); this one addresses 0. [ksi-coverage]
examples/broken/security-decision-record.json:29:24: error: keySecurityIndicators[0].ksiValidation: KSI-CMT-LMC has no ksiValidation statement. [missing-statement]
examples/broken/security-decision-record.json:36:31: error: keySecurityIndicators[0].ksiEvidence[0].evidenceLocation: Evidence Location "evidence/change-reconciliation-2026-11.json" is not a full URI with a scheme, such as https://example.com/page. [schema]
examples/broken/security-decision-record.json:53:9: warning: keySecurityIndicators[1].ksiEvidence[0]: Evidence has neither an evidenceLocation nor evidenceText. [empty-evidence]
examples/broken/security-decision-record.json:60:16: error: keySecurityIndicators[2].ksiId: "KSI-IAM-APN" is not a KSI in FedRAMP CR26.v33. Did you mean "KSI-IAM-APM"? [unknown-id]
examples/broken/security-decision-record.json:73:16: error: keySecurityIndicators[3].ksiId: "KSI-SVC-SIN" is already described in keySecurityIndicators[1]. [duplicate-entry]
examples/broken/security-decision-record.json:80:19: error: keySecurityIndicators[3].ksiTests: Key "ksiTests" appears more than once in this object. JSON parsers keep only one of the values, so the others are silently lost. [duplicate-key]
9 errors, 2 warnings in 1 file.
```

[`examples/broken`](https://github.com/jackhansen10/fedramp-lint/tree/main/examples/broken)
has a broken overview to go with that record, and
[`examples/valid`](https://github.com/jackhansen10/fedramp-lint/tree/main/examples/valid)
shows a clean Class A package.

The exit code is 0 when nothing reaches the `--fail-on` severity (`error` by default),
1 when something does, and 2 for a usage error. Finding no FedRAMP documents at all
counts as a usage error, so a CI job pointed at the wrong directory fails instead of
passing with nothing checked.

## What it checks

Every FedRAMP document type with a published schema is validated against it. The
Security Decision Record (SDR) also gets the checks that need FedRAMP's rules, and the
KSIs and controls a significant change notification lists as impacted are checked
against the same lists.
Reports, incident reports and change notifications are checked for dates that run
backwards, and any date that records something already done, such as an update, a
detection or a finished evaluation, is checked for being in the future. An Ongoing
Certification Report is also checked for planning far enough ahead.

| Rule | Severity | Checks that | Source |
| --- | --- | --- | --- |
| `schema` | error | The document matches FedRAMP's JSON Schema for its type. | [FedRAMP/schemas](https://github.com/FedRAMP/schemas) |
| `duplicate-key` | error | No object repeats a key. | RFC 8259, section 4 |
| `placeholder-text` | warning | No text is left as TODO, TBD, FIXME, lorem ipsum or `<insert ...>`. | SDR-CSO-FRR, SDR-CSX-KSI |
| `unreachable-url` | warning | No link points at a local file, `localhost`, a private IP address, or a `.internal`, `.local` or `home.arpa` host that reviewers can't reach. | CDS-TRC-PAC, SDR-CSO-FRR |
| `unknown-id` | error | Every FedRAMP Rule (FRR) and KSI ID exists, with a suggestion for typos. | SDR-CSO-FRR, SDR-CSX-KSI, SCN-CSO-INF |
| `unknown-control` | warning | Every control ID is in FedRAMP's Rev5 control list. `AC-2(1)` and `AC-02-01` both work. | SDR-CSF-CTF, SCN-CSO-INF |
| `port-number` | error | Every port is a single port from 1 to 65535 or a range written `start-end`. | [FedRAMP/schemas](https://github.com/FedRAMP/schemas) |
| `duplicate-entry` | error | Each rule, KSI and control appears once. | SDR-CSO-FRR |
| `ksi-coverage` | error | A 20x record covers every KSI its class requires, and a Class A record also covers 5 optional ones. | SDR-CSX-KSI, FRC-CLA-KSI |
| `missing-statement` | error | Each KSI has implementation and validation statements, and each rule has the statements its class calls for. | SDR-CSO-FRR, SDR-CSX-KSI |
| `empty-evidence` | warning | Every piece of evidence has a location or inline text. | SDR-CSO-FRR |
| `stale-evidence` | warning | Evidence was updated within `--max-evidence-age` days. Off unless you set it. | SDR-CSX-KSI |
| `future-date` | error | No date of something that already happened, such as a last update, a detection or a finished evaluation, is in the future. Planned dates are not checked. | SDR-CSO-MTD, [FedRAMP/schemas](https://github.com/FedRAMP/schemas) |
| `date-order` | error | No report period, incident timeline or planned change ends before it starts, and no incident is detected before it started. | IEC-CSO-IIR, [FedRAMP/schemas](https://github.com/FedRAMP/schemas) |
| `planning-horizon` | error | An Ongoing Certification Report's planned changes run at least 3 months past the end of its report period. | CCM-OCR-AVL |
| `pain-reduction` | error | A vulnerability's projected next reduction targets an N-rating below its current one. | VER-RPT-VDT |
| `duplicate-vulnerability` | error | No two vulnerability records share a provider tracking ID, including across the active and accepted lists of a historical snapshot. | VER-RPT-VDT, VER-RPT-AVI |
| `profile-mismatch` | warning, or error when overviews disagree | The overview's certification type and class agree with `--type`, `--class` and any other overview. | FRC-CSO-FCP |

Two problems with a file as a whole are always reported: `json-syntax`, with the line
and column of the error, and `document-type`, for a file you named that isn't
recognizably a FedRAMP document.

`fedramp-lint --list-rules` prints the same list.

### Certification type and class

`ksi-coverage` and `missing-statement` depend on the certification type (20x or Rev5)
and class (A to D). They're read from the Certification Package Overview when you lint
it alongside the SDR, or you can pass `--type` and `--class`. When the class is
unknown, or it's B or C and nothing says whether the package is 20x or Rev5, coverage
isn't checked and you get a note saying so. If a flag disagrees with
the overview, the flag wins and `profile-mismatch` points at the overview's value, so a
stale `--class` in a CI job can't quietly check the package against the wrong class.
If the overviews in one run disagree, none of their values is used and `profile-mismatch`
reports an error on each of them. That usually means a directory still holds an old overview.
A `--type` and `--class` that can't go together, such as Rev5 Class A, is a usage error.

### Document types

Each file's type comes from its `$schema` property when that names a FedRAMP schema,
and otherwise from its top-level keys. Detection from keys is a best guess, so give
your documents a `$schema` or pass `--document-type`.

## Options

`fedramp-lint --help` has the full list. The ones you'll use most:

```text
--class {A,B,C,D}        certification class (default: from the package overview)
--type {20x,Rev5}        certification type (default: from the package overview)
--document-type TYPE     treat every file as this document type
--format {text,json,sarif,github}
--fail-on {error,warning,note}
--disable RULE[,RULE]    turn rules off (repeatable)
--max-evidence-age DAYS  warn about evidence older than DAYS days
--rules FILE             use a newer fedramp-consolidated-rules.json
```

## In CI

`--format github` prints each finding as a workflow command, and GitHub shows it as an
annotation on the run and on the line it points at in the pull request:

```yaml
- run: fedramp-lint package/ --format github
```

GitHub shows a limited number of annotations per step, but the job log has every
finding. If the repository has code scanning (a private one needs GitHub Advanced
Security), you can upload SARIF instead:

```yaml
- run: fedramp-lint package/ --format sarif > fedramp-lint.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: fedramp-lint.sarif
```

With the SARIF uploaded, findings show up as code scanning alerts on the lines they
point at. `--format json` gives the same findings as plain JSON for other tools.

## With pre-commit

```yaml
repos:
  - repo: https://github.com/jackhansen10/fedramp-lint
    rev: v0.2.0
    hooks:
      - id: fedramp-lint
        args: [package/]
```

Put your package directory in `args`. The hook runs whenever a JSON file changes and
lints the whole directory rather than just the staged files, so the record is always
checked against the class in its overview. Flags such as `--class` or `--fail-on` go in
`args` too.

## FedRAMP data

The schemas and the Consolidated Rules are bundled, so results don't change under you
and nothing is fetched at run time.
[PROVENANCE.md](https://github.com/jackhansen10/fedramp-lint/blob/main/src/fedramp_lint/data/PROVENANCE.md)
records the release and the exact commits. A weekly job opens a pull request when
FedRAMP publishes a change; if you need a rules release before it lands, pass it with
`--rules`.

This project isn't affiliated with or endorsed by FedRAMP or GSA. A clean run doesn't
mean a package meets FedRAMP's requirements. It catches the mistakes a machine can
catch, so reviewers can spend their time on the rest.

## Contributing

[CONTRIBUTING.md](https://github.com/jackhansen10/fedramp-lint/blob/main/CONTRIBUTING.md)
covers the development setup and how to add a check.

## License

[Apache-2.0](https://github.com/jackhansen10/fedramp-lint/blob/main/LICENSE). The bundled FedRAMP
data is a US government work in the public domain.
