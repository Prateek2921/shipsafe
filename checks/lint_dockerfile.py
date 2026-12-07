#!/usr/bin/env python3
"""Lint a Dockerfile for security, supply-chain and image-size problems.

Usage: python lint_dockerfile.py --file Dockerfile
Exit codes: 0 pass/warn, 1 critical or high finding, 2 unreadable file.
"""

import argparse
import re
import sys

WEIGHTS = {"critical": 25, "high": 15, "medium": 7, "low": 3}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", default="Dockerfile")
    args = parser.parse_args()
    try:
        with open(args.file, "r", encoding="utf-8-sig", errors="replace") as handle:
            raw_lines = handle.readlines()
    except OSError as exc:
        print("Could not read %s: %s" % (args.file, exc))
        return 2

    instructions = []
    for number, raw in enumerate(raw_lines, 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        match = re.match(r"([A-Za-z]+)\s*(.*)", text)
        if match:
            instructions.append((number, match.group(1).upper(), match.group(2)))

    last_from = -1
    for index, (_, keyword, _) in enumerate(instructions):
        if keyword == "FROM":
            last_from = index

    findings = []

    def add(line, severity, rule, why, fix):
        findings.append((line, severity, rule, why, fix))

    stage_has_user = False
    stage_user_root = False
    stage_user_line = 0
    stage_has_healthcheck = False
    stage_has_cmd = False

    for index, (line, keyword, body) in enumerate(instructions):
        in_final = index > last_from
        if keyword == "FROM":
            image = body.split()[0] if body else ""
            if ":" not in image or image.endswith(":latest"):
                add(line, "medium", "Base image not pinned",
                    "Tags move; builds become unreproducible",
                    "Pin a version or digest, for example python:3.12-slim")
        elif keyword == "USER" and in_final:
            stage_has_user = True
            stage_user_line = line
            stage_user_root = body.strip().lower() in ("root", "0", "0:0")
        elif keyword == "HEALTHCHECK" and in_final:
            stage_has_healthcheck = True
        elif keyword in ("CMD", "ENTRYPOINT") and in_final:
            stage_has_cmd = True
        elif keyword == "ADD":
            lowered = body.lower()
            if lowered.startswith(("http://", "https://")) or lowered.endswith(
                    (".tar", ".tar.gz", ".tgz", ".zip")):
                add(line, "medium", "ADD used for a URL or archive",
                    "ADD hides extraction and remote downloads in the build",
                    "Use COPY, or download with curl and verify a checksum")
        elif keyword in ("ENV", "ARG"):
            name = body.split("=")[0].strip() if body else ""
            if re.search(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", name, re.I):
                add(line, "critical", "Possible secret in %s" % keyword,
                    "Secrets in image metadata leak to anyone with the image",
                    "Use BuildKit secrets or runtime environment injection")
        elif keyword == "RUN":
            lowered = body.lower()
            downloads = ("curl", "wget")
            pipes_to_shell = re.search(r"[^|;&]*\|\s*(?:ba)?sh\b", lowered)
            if any(tool in lowered for tool in downloads) and pipes_to_shell:
                add(line, "critical", "Downloads and pipes to a shell",
                    "A compromised endpoint runs arbitrary code in your image",
                    "Download, verify a checksum, then execute")
            if re.search(r"\bchmod\s+0?777\b", lowered):
                add(line, "high", "World-writable permissions",
                    "Every user can write and execute the path",
                    "Grant the narrowest mode the process needs")
            if re.search(r"(^|\s)sudo(\s|$)", lowered):
                add(line, "high", "sudo inside the image",
                    "Builds should not need privilege escalation",
                    "Run the step as the correct user")
            if "apt-get install" in lowered:
                if "--no-install-recommends" not in lowered:
                    add(line, "low", "apt-get without --no-install-recommends",
                        "Pulls unnecessary packages and attack surface",
                        "Add --no-install-recommends")
                if "rm -rf /var/lib/apt/lists" not in lowered:
                    add(line, "low", "Package lists left in the layer",
                        "Adds size to the image",
                        "Clean /var/lib/apt/lists in the same RUN")
            if "pip install" in lowered and "==" not in lowered:
                add(line, "low", "Unpinned pip install",
                    "Builds can change between runs",
                    "Pin versions with ==")
        elif keyword == "EXPOSE" and re.search(r"\b22\b", body):
            add(line, "medium", "SSH port exposed",
                "Containers should not run SSH",
                "Remove it and use exec or a debug sidecar")

    if stage_has_cmd and not stage_has_user:
        add(instructions[last_from][0] if last_from >= 0 else 0, "high",
            "No USER in the final stage",
            "The container runs as root by default",
            "Create a user and add USER app before CMD")
    if stage_user_root:
        add(stage_user_line, "high",
            "Runs as root", "Root inside the container weakens isolation",
            "Add USER app with a numeric non-root UID")
    if stage_has_cmd and not stage_has_healthcheck:
        add(instructions[last_from][0] if last_from >= 0 else 0, "low",
            "No HEALTHCHECK", "Orchestrators cannot tell a hung container from a live one",
            "Add a HEALTHCHECK that checks the real dependency")

    score = 100
    for _, severity, _, _, _ in findings:
        score -= WEIGHTS.get(severity, 0)
    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    critical = sum(1 for item in findings if item[1] == "critical")
    high = sum(1 for item in findings if item[1] == "high")
    verdict = "FAIL" if (critical or high) else "WARN" if findings else "PASS"

    lines = ["**Verdict: %s** | Score: %d/100 (%s)" % (verdict, score, grade), ""]
    if findings:
        lines.append("| Line | Severity | Rule | Why | Fix |")
        lines.append("| --- | --- | --- | --- | --- |")
        for line, severity, rule, why, fix in findings:
            lines.append("| %s | %s | %s | %s | %s |" % (line, severity, rule, why, fix))
    else:
        lines.append("No findings. Still scan the built image for package vulnerabilities.")
    print("\n".join(lines))
    return 1 if (critical or high) else 0


if __name__ == "__main__":
    sys.exit(main())
