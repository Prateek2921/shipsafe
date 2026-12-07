#!/usr/bin/env python3
"""Review a SQL migration for destructive, locking or deploy-breaking statements.

Usage: python review_sql.py --file migration.sql
Exit codes: 0 no critical/high findings, 1 critical/high found, 2 unreadable file.
"""

import argparse
import re
import sys

RULES = [
    ("critical", r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b",
     "Drops an object and its data",
     "Rename or archive first; drop in a later release after backups"),
    ("critical", r"\bDROP\s+COLUMN\b",
     "Drops a column and its data",
     "Stop reading it, ship that, then drop after a release"),
    ("critical", r"\bTRUNCATE\b",
     "Empties a table",
     "Use a scoped DELETE, or archive rows first"),
    ("critical", r"\bDELETE\s+FROM\b(?![\s\S]*\bWHERE\b)",
     "DELETE without WHERE affects every row",
     "Add a WHERE clause or a LIMIT in a transaction"),
    ("critical", r"\bUPDATE\s+[A-Za-z0-9_.\"]+\s+SET\b(?![\s\S]*\bWHERE\b)",
     "UPDATE without WHERE affects every row",
     "Add a WHERE clause and verify the count first"),
    ("high", r"\bADD\s+COLUMN\b[\s\S]*\bNOT\s+NULL\b(?![\s\S]*\bDEFAULT\b)",
     "NOT NULL column without a default fails on existing rows",
     "Add it nullable, backfill, then set NOT NULL"),
    ("high", r"\bALTER\s+COLUMN\s+\S+\s+TYPE\b",
     "Type change rewrites the table and locks writes",
     "Add a new column, dual-write, backfill, then switch reads"),
    ("high", r"\bCREATE\s+(UNIQUE\s+)?INDEX\b(?![\s\S]*\bCONCURRENTLY\b)",
     "Index build locks writes on large tables",
     "Use CREATE INDEX CONCURRENTLY outside a transaction"),
    ("high", r"\bADD\s+CONSTRAINT\b[\s\S]*\bFOREIGN\s+KEY\b(?![\s\S]*\bNOT\s+VALID\b)",
     "Foreign key validates and locks both tables",
     "Add it NOT VALID, then VALIDATE CONSTRAINT separately"),
    ("high", r"\bRENAME\s+(TO|COLUMN)\b",
     "Rename breaks deployed code immediately",
     "Add the new name, dual-write, migrate readers, then remove the old one"),
    ("high", r"\bALTER\s+TABLE\b[\s\S]*\bSET\s+NOT\s+NULL\b",
     "SET NOT NULL scans the table and fails on null rows",
     "Backfill nulls, add a CHECK constraint NOT VALID, validate, then set NOT NULL"),
    ("medium", r"\bDROP\s+INDEX\b",
     "Dropping an index can slow queries",
     "Confirm no query depends on it; drop concurrently"),
    ("medium", r"\bALTER\s+TABLE\b[\s\S]*\bADD\s+COLUMN\b[\s\S]*\bDEFAULT\b",
     "Adding a column with a default can rewrite older databases",
     "Check engine version; add without default, backfill, then set it"),
]


def statements(sql):
    clean = re.sub(r"--[^\n]*", "", sql)
    clean = re.sub(r"/\*[\s\S]*?\*/", "", clean)
    parts = []
    start = 1
    buffer = []
    line = 1
    for char in clean:
        if char == "\n":
            line += 1
        if char == ";":
            text = "".join(buffer).strip()
            if text:
                parts.append((start, text))
            buffer = []
            start = line + 1
        else:
            if not buffer:
                start = line
            buffer.append(char)
    tail = "".join(buffer).strip()
    if tail:
        parts.append((start, tail))
    return parts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    args = parser.parse_args()
    try:
        with open(args.file, "r", encoding="utf-8", errors="replace") as handle:
            sql = handle.read()
    except OSError as exc:
        print("Could not read %s: %s" % (args.file, exc))
        return 2

    found = []
    for line, statement in statements(sql):
        normalized = re.sub(r"\s+", " ", statement).strip().upper()
        for severity, pattern, issue, fix in RULES:
            if re.search(pattern, normalized):
                found.append((line, severity, issue, fix))

    seen = set()
    unique = []
    for item in found:
        key = (item[0], item[2])
        if key not in seen:
            seen.add(key)
            unique.append(item)

    critical = sum(1 for item in unique if item[1] == "critical")
    high = sum(1 for item in unique if item[1] == "high")
    medium = sum(1 for item in unique if item[1] == "medium")

    if critical:
        verdict = "BLOCK"
    elif high:
        verdict = "REVIEW"
    else:
        verdict = "SAFE"

    lines = ["**Verdict: %s**" % verdict, "",
             "Critical: %d | High: %d | Medium: %d" % (critical, high, medium), ""]
    if unique:
        lines.append("| Line | Severity | Issue | Safe alternative |")
        lines.append("| --- | --- | --- | --- |")
        for line, severity, issue, fix in unique:
            lines.append("| %d | %s | %s | %s |" % (line, severity, issue, fix))
    else:
        lines.append("No destructive or locking statements matched the rules.")

    breaking = any("Drops" in item[2] or "Rename" in item[2] for item in unique)
    if breaking:
        lines.extend([
            "",
            "## Deploy order",
            "1. Add the new structure and backfill.",
            "2. Deploy code that reads and writes both shapes.",
            "3. Move all reads to the new shape.",
            "4. Remove the old structure in a later release.",
        ])

    lines.extend(["", "## Rollback"])
    if any(item[1] == "critical" and ("Drops" in item[2] or "Empties" in item[2])
           for item in unique):
        lines.append("Not reversible. Restore from a backup taken before the run.")
    else:
        lines.append("Write the inverse statements before running, and test them in staging.")
    print("\n".join(lines))
    return 1 if (critical or high) else 0


if __name__ == "__main__":
    sys.exit(main())
