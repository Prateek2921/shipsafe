<div align="center">

<img src="assets/banner.svg" alt="ShipSafe — eleven read-only checks before you ship" width="100%" />

<br />

[![CI](https://img.shields.io/github/actions/workflow/status/Prateek2921/shipsafe/ci.yml?branch=main&style=for-the-badge&label=CI&logo=github)](https://github.com/Prateek2921/shipsafe/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)
[![Checks](https://img.shields.io/badge/Checks-11-2dd4bf?style=for-the-badge)](#the-eleven-checks)
[![PRs](https://img.shields.io/badge/PRs-welcome-60a5fa?style=for-the-badge)](#contributing)

**Eleven read-only checks before you ship.**

ShipSafe catches the release mistakes tests usually miss: a breaking API change, a destructive migration, a root container, a public database port, a missing security header, a copyleft dependency, a noisy log, a catastrophic regex, and a cron job that runs every minute.

[Quick start](#quick-start) · [The checks](#the-eleven-checks) · [GitHub Action](#use-it-as-a-github-action) · [Why it is safe](#design-principles) · [Bundles](#need-the-whole-release-in-one-verdict)

</div>

---

## Why ShipSafe

Most release tooling answers **"does it work?"**

ShipSafe answers **"what will this break?"**

It is deliberately small: one Python file per check, standard library only, no install step, no network calls, no writes. Every finding tells you why it matters and what to do instead, and every check exits non-zero so CI can stop the release.

> A pass means *nothing obvious is wrong*. A finding means *look here before you ship*. Neither is a substitute for staging.

## The eleven checks

| | Check | Input | What it catches |
| :--: | --- | --- | --- |
| 🧩 | **openapi** | two OpenAPI 3 JSON specs | Removed endpoints, newly required params, narrowed enums, dropped response fields |
| 🗄️ | **sql** | `.sql` migration | `DROP`, unscoped `UPDATE`/`DELETE`, locking index builds, unsafe renames |
| 🐳 | **dockerfile** | `Dockerfile` | Root user, secrets in `ENV`, download piped to a shell, world-writable paths, unpinned base |
| 🌍 | **terraform** | `terraform show -json` plan | Destroyed stateful resources, `0.0.0.0/0` on sensitive ports, public buckets |
| ☸️ | **kubernetes** | Kubernetes JSON | Privileged containers, host namespaces, `hostPath`, missing limits |
| 🛡️ | **headers** | header dump or JSON | Missing HSTS/CSP, weak cookies, version disclosure |
| ♿ | **html** | static HTML | Missing `alt`, unlabeled inputs, empty links, zoom disabled, skipped headings |
| 📦 | **licenses** | `package-lock.json` or `npm ls --json` | GPL/AGPL and unknown licenses |
| 📊 | **logs** | `.log` file | Ranked error signatures with first/last timestamps |
| 🧨 | **regex** | pattern string | Nested quantifiers and overlapping alternation (ReDoS) |
| ⏰ | **cron** | five-field expression | Every-minute jobs, same-minute spikes, day-of-month traps |

## Quick start

```bash
git clone https://github.com/Prateek2921/shipsafe.git
cd shipsafe

python shipsafe.py --list
```

Run any check through one entry point:

```bash
# Breaking changes between two API versions
python shipsafe.py --check openapi \
  --old tests/fixtures/openapi-old.json \
  --new tests/fixtures/openapi-new.json

# A migration that drops a column
python shipsafe.py --check sql --path migrations/0042_add_status.sql

# A container that runs as root
python shipsafe.py --check dockerfile --path Dockerfile

# A regex that can hang the event loop
python shipsafe.py --check regex --value "(a+)+$"

# A cron job that fires every five minutes
python shipsafe.py --check cron --value "*/5 * * * *"
```

Or run a check directly:

```bash
python checks/diff_openapi.py --old v1.json --new v2.json --format json
python checks/review_sql.py --file migration.sql
```

No `pip install`. No virtualenv. Python 3.9 or newer.

## Use it as a GitHub Action

```yaml
name: ShipSafe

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
        uses: Prateek2921/shipsafe@main
        with:
          check: openapi
          old: api/openapi-v1.json
          new: api/openapi-v2.json

      - name: Dockerfile
        uses: Prateek2921/shipsafe@main
        with:
          check: dockerfile
          path: Dockerfile
```

The action is composite: it works on any runner with Python 3.9+ and needs no build step. Pin `@main` to a release tag once you depend on it.

### Inputs

| Input | Required | Used by |
| --- | :--: | --- |
| `check` | ✅ | all |
| `path` | file checks | `sql`, `dockerfile`, `terraform`, `kubernetes`, `headers`, `html`, `licenses`, `logs` |
| `old`, `new` | `openapi` | `openapi` |
| `value` | expression checks | `regex`, `cron` |

### Exit codes

| Code | Meaning |
| :--: | --- |
| `0` | No blocking finding |
| `1` | A critical/high finding, or a breaking API change |
| `2` | The check could not run: bad input, unreadable file, invalid expression |

## See it work

<details>
<summary><b>OpenAPI: a query parameter silently became required</b></summary>

```text
$ python shipsafe.py --check openapi --old v1.json --new v2.json

# API breaking-change report

Old spec version: 1.0.0
New spec version: 2.0.0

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

Exit code: `1`.

</details>

<details>
<summary><b>Dockerfile: secrets, curl-pipe-shell and a root user</b></summary>

```text
$ python shipsafe.py --check dockerfile --path Dockerfile

**Verdict: FAIL** | Score: 0/100 (F)

| Line | Severity | Rule | Why | Fix |
| --- | --- | --- | --- | --- |
| 2 | critical | Possible secret in ENV | Secrets in image metadata leak to anyone with the image | Use BuildKit secrets or runtime environment injection |
| 4 | critical | Downloads and pipes to a shell | A compromised endpoint runs arbitrary code in your image | Download, verify a checksum, then execute |
| 3 | high | Runs as root | Root inside the container weakens isolation | Add USER app with a numeric non-root UID |
```

Exit code: `1`.

</details>

<details>
<summary><b>SQL: an unbounded UPDATE and a dropped column</b></summary>

```text
$ python shipsafe.py --check sql --path migration.sql

**Verdict: BLOCK**

Critical: 2 | High: 2 | Medium: 0

| Line | Severity | Issue | Safe alternative |
| --- | --- | --- | --- |
| 2 | critical | UPDATE without WHERE affects every row | Add a WHERE clause and verify the count first |
| 3 | critical | Drops a column and its data | Stop reading it, ship that, then drop after a release |

## Deploy order
1. Add the new structure and backfill.
2. Deploy code that reads and writes both shapes.
3. Move all reads to the new shape.
4. Remove the old structure in a later release.
```

Exit code: `1`.

</details>

## Design principles

| | Principle | What it means in practice |
| :--: | --- | --- |
| 🔒 | **Read-only** | Nothing is modified, deployed or sent anywhere. Point it at a file and read the report. |
| 📦 | **Zero dependencies** | Python 3.9+ and the standard library. No `pip`, no lockfile, no supply chain of its own. |
| ⚡ | **CI-shaped** | `0` passes, `1` blocks, `2` means the check itself failed. No parsing required. |
| 🧭 | **Explainable** | Every finding has a severity, a reason and a concrete fix. No mystery scores. |
| 🪶 | **Small on purpose** | One file per check, easy to read, fork and audit in a lunch break. |

## Project layout

```text
shipsafe/
├── assets/banner.svg        # this README's banner
├── action.yml               # composite GitHub Action
├── shipsafe.py              # one CLI for all eleven checks
├── checks/                  # one standalone script per check
├── tests/
│   ├── run_smoke.py         # runs every check against a fixture
│   └── fixtures/            # small inputs, good and bad
└── .github/workflows/ci.yml # Python 3.9 + 3.12 smoke tests
```

## Development

```bash
python tests/run_smoke.py
```

The smoke test runs all eleven checks against the fixtures, asserts a report and the expected exit code, checks the clean Dockerfile scores 100/100, and verifies invalid regex/cron inputs are rejected with exit `2`. CI runs the same suite on Python 3.9 and 3.12.

## Limits

These are static, pattern-based first passes. They cannot see your database size, replication lag, cluster admission policies, real browser behaviour, image contents or legal obligations. A pass is **"nothing obvious"**, not **"safe"**. A finding is a prompt to look, not a guarantee of breakage.

## Need the whole release in one verdict?

The same checks are packaged as runnable project-level bundles on Agensi, with a single combined verdict and `--json` output for CI:

| Bundle | Checks | Price |
| --- | :--: | :--: |
| [Release Safety Suite](https://agensi.io/skills/release-safety-suite) | 11 | $19 |
| [Pre-Deploy Safety Bundle](https://agensi.io/skills/pre-deploy-safety-bundle) | 5 | $12 |
| [Container and Cloud Security Bundle](https://agensi.io/skills/container-and-cloud-security-bundle) | 5 | $12 |
| [Web Launch Safety Bundle](https://agensi.io/skills/web-launch-safety-bundle) | 4 | $9 |
| [Incident Triage Bundle](https://agensi.io/skills/incident-triage-bundle) | 3 | $5 |

The scripts in this repository stay free and MIT-licensed either way. The bundles add orchestration, not a different scanner.

## Contributing

Found a false positive, a false negative, or a release mistake ShipSafe should catch? Open an issue with a small input that reproduces it. Pull requests are welcome; please add a fixture and a smoke case with the fix.

## License

MIT — see [LICENSE](LICENSE).

<div align="center">
<br />
<sub>Built by <a href="https://github.com/Prateek2921">Prateek</a> · If ShipSafe saved you a bad deploy, a ⭐ helps.</sub>
</div>
