# Contributing

Bug reports with a sample file (scrubbed of anything real) are the most useful thing
you can send. If FedRAMP changed a schema or a rule and the linter disagrees with it,
say which release.

## Adding a check

Checks live in `src/fedramp_lint/checks.py`. Each one is a function that receives the
document and the lint context and yields `Issue`s:

```python
@check(
    "my-check",
    severity=Severity.WARNING,
    summary="One sentence saying what a passing document looks like.",
    reference="SDR-CSO-FRR",
    applies_to=[SDR],
)
def my_check(doc: Document, ctx: Context) -> Iterator[Issue]:
    for index, entry in _entries(doc.data, "fedRampRequirements"):
        if ...:
            yield Issue(("fedRampRequirements", index, "frrID"), "What is wrong, in a sentence.")
```

A few rules keep the output trustworthy:

- Every check cites the FedRAMP rule or schema that requires it. If you can't point at
  one, it belongs in a separate tool.
- Don't assume the document matches its schema. The `schema` check reports that, so
  skip anything that isn't the shape you expect.
- Point `Issue.path` at the most specific field you can. It becomes the line and
  column in the output.
- Write messages for the person fixing the file: what is wrong and, where possible,
  what it should be.

Add tests to `tests/test_checks.py` that break the valid example in one small way.

## FedRAMP data

Don't edit the files in `src/fedramp_lint/data` by hand. Run
`uv run --no-project python scripts/refresh_fedramp_data.py` to copy FedRAMP's latest
rules and schemas and update PROVENANCE.md; the weekly refresh workflow does the same
and opens a pull request. Tests should read the release from the bundled data rather
than naming it, so a refresh only fails them when FedRAMP really changed something.

## Development

```console
$ uv sync
$ uv run pytest
$ uv run ruff check && uv run ruff format --check && uv run mypy
```

CI runs the same commands on Python 3.11 to 3.13, along with CodeQL and a gitleaks
scan of the full history. Changes reach `main` through a pull request once those
checks pass.
