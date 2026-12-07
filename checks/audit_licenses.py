#!/usr/bin/env python3
"""Audit npm dependency licenses from a lockfile or npm ls JSON.

Usage: python audit_licenses.py --file package-lock.json
Exit codes: 0 no strong/unknown licenses, 1 strong or unknown found, 2 unreadable file.
"""

import argparse
import json
import sys


def classify(text):
    value = (text or "").strip().upper()
    if not value or value in ("UNLICENSED", "UNKNOWN", "NONE", "SEE LICENSE IN"):
        return "unknown"
    if " OR " in value:
        options = [classify(part) for part in value.split(" OR ")]
        if "permissive" in options:
            return "permissive"
    if "AGPL" in value:
        return "strong"
    if any(marker in value for marker in ("LGPL", "MPL", "EPL", "CDDL")):
        return "weak"
    if "GPL" in value:
        return "strong"
    if any(marker in value for marker in
           ("MIT", "ISC", "BSD", "APACHE", "UNLICENSE", "CC0", "0BSD")):
        return "permissive"
    return "unknown"


def walk_dependencies(dependencies, found):
    for name, meta in (dependencies or {}).items():
        if not isinstance(meta, dict):
            continue
        found.append((name, meta.get("version", ""), meta.get("license")))
        walk_dependencies(meta.get("dependencies"), found)


def collect(data):
    found = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                found.append((item.get("name", "?"), item.get("version", ""),
                              item.get("license")))
    elif isinstance(data, dict) and isinstance(data.get("packages"), dict):
        for path, meta in data["packages"].items():
            if not path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            found.append((name, meta.get("version", ""), meta.get("license")))
    elif isinstance(data, dict):
        walk_dependencies(data.get("dependencies"), found)
    unique = {}
    for name, version, license_text in found:
        unique[(name, version)] = license_text
    return [(name, version, text) for (name, version), text in unique.items()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    args = parser.parse_args()
    try:
        with open(args.file, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except Exception as exc:  # noqa: BLE001
        print("Could not read %s: %s" % (args.file, exc))
        return 2

    packages = collect(data)
    if not packages:
        print("No packages found. Pass a package-lock.json or npm ls --json output.")
        return 2

    counts = {"permissive": 0, "weak": 0, "strong": 0, "unknown": 0}
    flagged = []
    for name, version, license_text in packages:
        group = classify(license_text)
        counts[group] += 1
        if group in ("strong", "unknown"):
            severity = "critical" if "AGPL" in (license_text or "").upper() else "high"
            action = ("Replace it, isolate it behind a service boundary, or publish "
                      "the source the license requires")
            if group == "unknown":
                action = "Read the package LICENSE file before shipping"
            flagged.append((severity, name, version, license_text or "missing", action))

    if counts["strong"] or counts["unknown"]:
        verdict = "ACTION NEEDED"
    elif counts["weak"]:
        verdict = "REVIEW"
    else:
        verdict = "CLEAR"

    lines = ["**Verdict: %s**" % verdict, "",
             "Packages: %d | Permissive: %d | Weak copyleft: %d | Strong copyleft: %d | Unknown: %d"
             % (len(packages), counts["permissive"], counts["weak"],
                counts["strong"], counts["unknown"]), ""]
    if flagged:
        lines.append("| Severity | Package | Version | License | Action |")
        lines.append("| --- | --- | --- | --- | --- |")
        for severity, name, version, license_text, action in flagged:
            lines.append("| %s | %s | %s | %s | %s |"
                         % (severity, name, version, license_text, action))
    else:
        lines.append("No strong copyleft or unknown licenses found.")
    lines.extend(["", "This is a metadata scan, not legal advice."])
    print("\n".join(lines))
    return 1 if (counts["strong"] or counts["unknown"]) else 0


if __name__ == "__main__":
    sys.exit(main())
