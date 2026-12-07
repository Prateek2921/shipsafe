# Release Safety

[![Release Safety CI](https://github.com/Prateek2921/release-safety/actions/workflows/ci.yml/badge.svg)](https://github.com/Prateek2921/release-safety/actions/workflows/ci.yml)

Eleven read-only checks that catch the release mistakes tests usually miss: a breaking API change, a destructive migration, a root container, a public database port, a missing security header, an inaccessible page, a copyleft dependency, a noisy log, a catastrophic regex and a cron job that runs every minute.

Every check is a single Python file, standard library only, no network calls, no writes. Run one directly or wire them into CI with the bundled GitHub Action.

## Why this exists

Most release tools answer "does it work?" These answer "what will this break?". They are deliberately small and deterministic:

- **Read-only.** Nothing is modified, deployed or sent anywhere.
- **Standard library only.** Python 3.9+, no `pip install`.
- **CI-shaped.** Exit `1` on a finding, so a workflow can block the merge.
- **Explainable.** Every finding says why it matters and what to do instead.

## Checks

| Check | Input | Catches |
| --- | --- | --- |
| `openapi` | old + new OpenAPI 3 JSON | Removed endpoints, required params, narrowed enums, dropped response fields |
| `sql` | `.sql` migration | `DROP`, unscoped `UPDATE`/`DELETE`, locking index builds, unsafe renames |
| `dockerfile` | `Dockerfile` | Root user, secrets in `ENV`, download piped to a shell, world-writable paths, unpinned base |
| `terraform` | `terraform show -json` plan | Destroyed stateful resources, `0.0.0.0/0` on sensitive ports, public buckets |
| `kubernetes` | Kubernetes JSON | Privileged containers, host namespaces, `hostPath`, missing limits |
| `headers` | header dump or JSON | Missing HSTS/CSP, weak cookies, version disclosure |
| `html` | static HTML | Missing `alt`, unlabeled inputs, empty links, zoom disabled, skipped headings |
| `licenses` | `package-lock.json` or `npm ls --json` | GPL/AGPL and unknown licenses |
| `logs` | `.log` file | Ranked error signatures with first/last timestamps |
| `regex` | pattern string | Nested quantifiers and overlapping alternation (ReDoS) |
| `cron` | five-field expression | Every-minute jobs, same-minute spikes, day-of-month traps |

## Quick start

```bash
git clone https://github.com/Prateek2921/release-safety.git
cd release-safety

python run_checks.py --list

python run_checks.py --check openapi \
  --old tests/fixtures/openapi-old.json \
  --new tests/fixtures/openapi-new.json

python run_checks.py --check dockerfile --path Dockerfile
python run_checks.py --check sql --path migrations/0042_add_status.sql
python run_checks.py --check cron --value "*/5 * * * *"
python run_checks.py --check regex --value "(a+)+$"
```

Each check can also be run on its own:

```bash
python checks/diff_openapi.py --old v1.json --new v2.json --format json
python checks/review_sql.py --file migration.sql
```

## Use it in GitHub Actions

```yaml
name: Release safety
on: [pull_request]

jobs:
  checks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: API compatibility
        uses: Prateek2921/release-safety@main
        with:
          check: openapi
          old: api/openapi-v1.json
          new: api/openapi-v2.json

      - name: Dockerfile
        uses: Prateek2921/release-safety@main
        with:
          check: dockerfile
          path: Dockerfile
```

The action is composite, so it works on any runner with Python 3.9+ and needs no build step. Pin `@main` to a release tag once you depend on it.

### Inputs

| Input | Required | Used by |
| --- | --- | --- |
| `check` | yes | all |
| `path` | for file checks | sql, dockerfile, terraform, kubernetes, headers, html, licenses, logs |
| `old`, `new` | for `openapi` | openapi |
| `value` | for expression checks | regex, cron |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No blocking finding |
| `1` | A critical/high finding (or breaking API change) |
| `2` | The check could not run: bad input, unreadable file, invalid expression |

## Example output

```text
**Verdict: BREAKING**

Breaking: 2 | Risky: 0 | Safe: 1

## Breaking changes

| Endpoint | Change | Why | What to do |
| --- | --- | --- | --- |
| GET /users | query parameter 'page' became required | Existing calls omit it | Make it optional or version the endpoint |
| GET /users | Response field removed at response 200.email | Clients read this field | Keep the field or version the endpoint |

## Suggested version bump

Major - breaking changes require a new version
```

## Repository layout

```text
release-safety/
├── action.yml              # composite GitHub Action
├── run_checks.py           # one entry point for all eleven checks
├── checks/                 # one standalone script per check
├── tests/
│   ├── run_smoke.py        # runs every check against a fixture
│   └── fixtures/           # small inputs that should fail
└── .github/workflows/ci.yml
```

## Development

```bash
python tests/run_smoke.py
```

The smoke test runs all eleven checks against the fixtures and asserts that each produces a report with the expected exit code, plus one invalid-input case per expression check. CI runs it on Python 3.9 and 3.12.

## Limits

These are static, pattern-based first passes. They cannot see your database size, replication lag, cluster admission policies, real browser behaviour, image contents or legal obligations. Treat a pass as "nothing obvious", not "safe". A finding is a prompt to look, not a guarantee of breakage.

## Bundles

If you want the checks wired together into a single project-level verdict, the same logic is packaged as runnable Agensi bundles: [Release Safety Suite](https://agensi.io/skills/release-safety-suite) (11 checks), [Pre-Deploy Safety Bundle](https://agensi.io/skills/pre-deploy-safety-bundle), [Container and Cloud Security Bundle](https://agensi.io/skills/container-and-cloud-security-bundle), [Web Launch Safety Bundle](https://agensi.io/skills/web-launch-safety-bundle) and [Incident Triage Bundle](https://agensi.io/skills/incident-triage-bundle). The scripts in this repository stay free and MIT-licensed either way.

## License

MIT. See [LICENSE](LICENSE).
