# Bundled FedRAMP data

Copied unchanged from FedRAMP's public repositories. FedRAMP publishes them as works
of the US government, in the public domain in the US and dedicated worldwide under
CC0 1.0.

| Files | Source | Commit | Date |
| --- | --- | --- | --- |
| `fedramp-consolidated-rules.json` (release CR26.v33) | https://github.com/FedRAMP/rules | `43e916b` | 2026-12-03 |
| `schemas/*.json` | https://github.com/FedRAMP/schemas | `5ab5b8a` | 2026-12-01 |

`scripts/refresh_fedramp_data.py` copies newer files over these and rewrites this
table; a weekly workflow runs it and opens a pull request when FedRAMP publishes a
change. Schema files keep FedRAMP's names and the linter finds them by name, so a
new schema date needs no code change. Users can also point `--rules` at a newer
rules file without upgrading.
