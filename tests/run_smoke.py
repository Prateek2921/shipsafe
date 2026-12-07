#!/usr/bin/env python3
"""Run every check against a fixture and assert a report plus expected exit code."""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")
RUNNER = os.path.join(ROOT, "run_checks.py")
FLAGS = {"--old", "--new", "--path", "--value"}

CASES = [
    ("openapi", ["--old", "openapi-old.json", "--new", "openapi-new.json"], 1),
    ("sql", ["--path", "migration.sql"], 1),
    ("dockerfile", ["--path", "Dockerfile"], 1),
    ("dockerfile", ["--path", "Dockerfile.good"], 0),
    ("terraform", ["--path", "plan.json"], 1),
    ("kubernetes", ["--path", "k8s.json"], 1),
    ("headers", ["--path", "headers.txt"], 0),
    ("html", ["--path", "page.html"], 0),
    ("licenses", ["--path", "package-lock.json"], 1),
    ("logs", ["--path", "app.log"], 0),
    ("regex", ["--value", "(a+)+$"], 1),
    ("cron", ["--value", "*/5 * * * *"], 0),
]

INVALID = [
    ("regex", ["--value", "("], 2),
    ("cron", ["--value", "not a cron"], 2),
]


def run(check, extra):
    args = [sys.executable, RUNNER, "--check", check]
    previous = None
    for item in extra:
        if item in FLAGS:
            args.append(item)
            previous = item
        elif previous == "--value":
            args.append(item)
            previous = None
        else:
            args.append(os.path.join(FIXTURES, item))
            previous = None
    return subprocess.run(args, capture_output=True, text=True, timeout=120)


def main():
    failures = []

    for check, extra, expected in CASES:
        result = run(check, extra)
        if result.returncode != expected:
            failures.append("%s: exit %d, expected %d\n%s"
                            % (check, result.returncode, expected, result.stderr.strip()))
        elif not result.stdout.strip():
            failures.append("%s: produced no report" % check)
        else:
            first = result.stdout.strip().splitlines()[0]
            print("ok   %-11s exit %d  %s" % (check, result.returncode, first[:90]))

    for check, extra, expected in INVALID:
        result = run(check, extra)
        if result.returncode != expected:
            failures.append("%s (invalid): exit %d, expected %d\n%s"
                            % (check, result.returncode, expected,
                               (result.stdout + result.stderr).strip()))
        else:
            print("ok   %-11s invalid input rejected with exit %d" % (check, expected))

    if failures:
        print("\nFAILURES")
        for failure in failures:
            print("- %s" % failure)
        return 1
    print("\nAll checks produced a report and the expected exit code.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
