#!/usr/bin/env python3
"""Release Safety - one CLI for eleven read-only release checks.

Usage:
  python run_checks.py --list
  python run_checks.py --check openapi --old old.json --new new.json
  python run_checks.py --check dockerfile --path Dockerfile
  python run_checks.py --check sql --path migrations/0042.sql
  python run_checks.py --check cron --value "0 3 * * *"

Exit codes: 0 pass, 1 finding, 2 the check could not run.
"""

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS_DIR = os.path.join(HERE, "checks")

# check name -> (script, how the input is passed, one-line description)
CHECKS = {
    "openapi": ("diff_openapi.py", "pair", "Breaking changes between two OpenAPI 3 specs"),
    "sql": ("review_sql.py", "path", "Data loss, locks and failed deploys in a SQL migration"),
    "dockerfile": ("lint_dockerfile.py", "path", "Root user, secrets and image bloat in a Dockerfile"),
    "terraform": ("review_plan.py", "path", "Destroyed data and public exposure in a Terraform plan"),
    "kubernetes": ("review_k8s.py", "path", "Privileged pods and host access in Kubernetes JSON"),
    "headers": ("audit_headers.py", "path", "Missing or weak HTTP security headers"),
    "html": ("audit_html.py", "path", "WCAG failures a static HTML page can prove"),
    "licenses": ("audit_licenses.py", "path", "Copyleft and unknown licenses in an npm lockfile"),
    "logs": ("group_logs.py", "path", "Ranked error signatures from a noisy log"),
    "regex": ("check_regex.py", "value", "Catastrophic backtracking in a regular expression"),
    "cron": ("check_cron.py", "value", "Overload and date traps in a five-field cron expression"),
}


def build_command(name, args):
    script, mode, _ = CHECKS[name]
    path = os.path.join(CHECKS_DIR, script)
    if not os.path.exists(path):
        raise SystemExit("Missing check script: %s" % path)
    if mode == "pair":
        if not (args.old and args.new):
            raise SystemExit("--check %s needs --old and --new" % name)
        return [sys.executable, path, "--old", args.old, "--new", args.new]
    if not args.path and not args.value:
        raise SystemExit("--check %s needs --path or --value" % name)
    if mode == "value":
        flag = "--pattern" if name == "regex" else "--expr"
        return [sys.executable, path, flag, args.value or args.path]
    return [sys.executable, path, "--file", args.path or args.value]


def main():
    parser = argparse.ArgumentParser(
        description="Run one of eleven read-only release safety checks.")
    parser.add_argument("--check", choices=sorted(CHECKS))
    parser.add_argument("--path", help="file to inspect")
    parser.add_argument("--value", help="raw value (cron expression or regex)")
    parser.add_argument("--old", help="old OpenAPI spec")
    parser.add_argument("--new", help="new OpenAPI spec")
    parser.add_argument("--list", action="store_true", help="list checks and exit")
    parser.add_argument("--version", action="version", version="release-safety 1.0.0")
    args = parser.parse_args()

    if args.list or not args.check:
        print("Available checks:")
        for name in sorted(CHECKS):
            print("  %-12s %s" % (name, CHECKS[name][2]))
        return 0

    command = build_command(args.check, args)
    try:
        finished = subprocess.run(command, timeout=120)
    except Exception as exc:  # noqa: BLE001
        print("Could not run %s: %s" % (args.check, exc))
        return 2
    return finished.returncode


if __name__ == "__main__":
    sys.exit(main())
