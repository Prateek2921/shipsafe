#!/usr/bin/env python3
"""Group log lines into ranked error signatures.

Usage: python group_logs.py --file app.log [--top 15]
Exit codes: 0 report produced, 2 unreadable file.
"""

import argparse
import json
import re
import sys

LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "CRITICAL")
LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b")
TIME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)")


def normalize(text):
    text = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                  "<uuid>", text, flags=re.I)
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", "<ts>", text)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", text)
    text = re.sub(r"\b0x[0-9a-f]+\b", "<hex>", text, flags=re.I)
    text = re.sub(r"\b[0-9a-f]{16,}\b", "<hex>", text, flags=re.I)
    text = re.sub(r'"[^"]*"', '"<str>"', text)
    text = re.sub(r"'[^']*'", "'<str>'", text)
    text = re.sub(r"\b\d+(?:\.\d+)?\s?(?:ms|s|us|ns|kb|mb|gb)?\b", "<n>", text, flags=re.I)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:200]


def parse_line(line):
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                level = str(data.get("level") or data.get("severity") or "UNKNOWN").upper()
                message = str(data.get("message") or data.get("msg") or stripped)
                stamp = data.get("timestamp") or data.get("time") or data.get("ts")
                return level, message, str(stamp) if stamp else None
        except ValueError:
            pass
    match = TIME_RE.match(stripped)
    stamp = match.group(1) if match else None
    level_match = LEVEL_RE.search(stripped)
    level = level_match.group(1).upper() if level_match else "UNKNOWN"
    if level == "WARNING":
        level = "WARN"
    if level_match:
        message = stripped[level_match.end():].strip(" -:|")
    else:
        message = stripped
    return level, message, stamp


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    parser.add_argument("--top", type=int, default=15)
    args = parser.parse_args()
    try:
        with open(args.file, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError as exc:
        print("Could not read %s: %s" % (args.file, exc))
        return 2

    groups = {}
    total = 0
    for line in lines:
        parsed = parse_line(line)
        if not parsed:
            continue
        total += 1
        level, message, stamp = parsed
        signature = "%s | %s" % (level, normalize(message))
        entry = groups.setdefault(signature, {
            "count": 0, "first": None, "last": None, "sample": message[:180],
        })
        entry["count"] += 1
        if stamp:
            entry["first"] = stamp if entry["first"] is None else min(entry["first"], stamp)
            entry["last"] = stamp if entry["last"] is None else max(entry["last"], stamp)

    errors = sum(entry["count"] for signature, entry in groups.items()
                 if signature.split("|", 1)[0].strip() in ("ERROR", "FATAL", "CRITICAL"))
    ranked = sorted(groups.items(), key=lambda pair: pair[1]["count"], reverse=True)[:args.top]

    print("**%d lines, %d error-level, %d distinct signatures**" % (total, errors, len(groups)))
    print("")
    print("| # | Count | Level | Signature | First | Last |")
    print("| --- | --- | --- | --- | --- | --- |")
    for index, (signature, entry) in enumerate(ranked, 1):
        level = signature.split("|", 1)[0].strip()
        text = signature.split("|", 1)[1].strip().replace("|", "\\|")[:140]
        print("| %d | %d | %s | %s | %s | %s |"
              % (index, entry["count"], level, text,
                 entry["first"] or "-", entry["last"] or "-"))

    if ranked:
        top_signature, top = ranked[0]
        print("")
        print("Top signature (count %d): %s" % (top["count"], top_signature))
        print("Sample line: %s" % top["sample"])
        if top["count"] == 1:
            print("This is a one-off; do not treat it as a pattern yet.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
