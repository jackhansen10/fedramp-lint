# Security

Please report vulnerabilities privately through
[GitHub's vulnerability reporting](https://github.com/jackhansen10/fedramp-lint/security/advisories/new),
not in a public issue. Include the version, the command you ran and a scrubbed sample
file if one triggers the problem.

Fixes go into the latest version on `main`.

fedramp-lint reads local JSON files and makes no network requests, so the main risks
are crafted input that crashes it, hangs it or makes it report a broken package as
clean. Those are all in scope.
