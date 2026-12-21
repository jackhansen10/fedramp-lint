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

## Releasing

Pushing a tag such as `v0.2.0` runs the release workflow. It checks that the tagged
commit is on `main`, builds the sdist and wheel, installs the wheel in a clean
environment, checks that its version matches the tag and that it lints the examples
correctly with the bundled rules and schemas, then publishes to PyPI and creates a
GitHub release with the same files.

1. Bump `__version__` in `src/fedramp_lint/__init__.py` in a pull request.
2. Once it's merged, tag the merge commit and push the tag:

   ```console
   $ git tag -s v0.2.0 -m v0.2.0
   $ git push origin v0.2.0
   ```

PyPI accepts the upload through
[trusted publishing](https://docs.pypi.org/trusted-publishers/), so the repository
holds no PyPI token. Before the first release, add a pending publisher on PyPI for
project `fedramp-lint`, repository `jackhansen10/fedramp-lint`, workflow `release.yml`
and environment `pypi`, and create the `pypi` environment under the repository's
settings with yourself as a required reviewer, so a pushed tag waits for approval
before anything is published. `v0.1.0` was tagged before this workflow existed, so the
first release to reach PyPI is the next version.
