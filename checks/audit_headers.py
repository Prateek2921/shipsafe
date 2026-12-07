#!/usr/bin/env python3
"""Score HTTP security headers from a header dump or JSON object.

Usage: python audit_headers.py --file headers.txt
Exit codes: 0 report produced, 2 unreadable file.
"""

import argparse
import json
import re
import sys

PENALTY = {"critical": 25, "high": 18, "medium": 9, "low": 4}


def load(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        if isinstance(data.get("headers"), dict):
            data = data["headers"]
        headers = {str(key).lower(): str(value) for key, value in data.items()}
        return headers, [value for key, value in headers.items() if key == "set-cookie"]
    headers = {}
    cookies = []
    for line in text.splitlines():
        if line.lower().startswith("http/"):
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        value = value.strip()
        if key == "set-cookie":
            cookies.append(value)
        headers[key] = value
    return headers, cookies


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    args = parser.parse_args()
    try:
        headers, cookies = load(args.file)
    except OSError as exc:
        print("Could not read %s: %s" % (args.file, exc))
        return 2

    findings = []

    def add(severity, header, status, why, value):
        findings.append((severity, header, status, why, value))

    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        add("high", "Strict-Transport-Security", "missing",
            "Browsers may still use plain HTTP", "max-age=31536000; includeSubDomains")
    else:
        match = re.search(r"max-age=(\d+)", hsts)
        if not match or int(match.group(1)) < 15552000:
            add("medium", "Strict-Transport-Security", "weak",
                "max-age is short", "max-age=31536000; includeSubDomains")
        elif "includesubdomains" not in hsts.lower():
            add("low", "Strict-Transport-Security", "weak",
                "Subdomains are not covered", "add includeSubDomains")

    csp = headers.get("content-security-policy", "")
    if not csp:
        add("high", "Content-Security-Policy", "missing",
            "No restriction on scripts or framing", "default-src 'self'; frame-ancestors 'none'")
    else:
        if "unsafe-inline" in csp:
            add("medium", "Content-Security-Policy", "weak",
                "unsafe-inline allows injected scripts", "Use nonces or hashes")
        if "unsafe-eval" in csp:
            add("medium", "Content-Security-Policy", "weak",
                "unsafe-eval allows string execution", "Remove eval and unsafe-eval")

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        add("medium", "X-Content-Type-Options", "missing or wrong",
            "Browsers may sniff a different content type", "nosniff")

    frame_ancestors = "frame-ancestors" in csp
    if not headers.get("x-frame-options") and not frame_ancestors:
        add("medium", "X-Frame-Options", "missing",
            "The page can be framed by another site", "DENY, or CSP frame-ancestors 'none'")

    referrer = headers.get("referrer-policy", "").lower()
    if not referrer:
        add("low", "Referrer-Policy", "missing",
            "Full URLs may leak to other sites", "strict-origin-when-cross-origin")
    elif referrer in ("unsafe-url", "no-referrer-when-downgrade"):
        add("low", "Referrer-Policy", "weak",
            "Leaks more of the URL than needed", "strict-origin-when-cross-origin")

    if not headers.get("permissions-policy"):
        add("low", "Permissions-Policy", "missing",
            "Browser features are left enabled", "camera=(), microphone=(), geolocation=()")

    for key in ("cross-origin-opener-policy", "cross-origin-embedder-policy",
                "cross-origin-resource-policy"):
        if not headers.get(key):
            add("low", key, "missing",
                "Cross-origin isolation is not set", "same-origin")

    server = headers.get("server", "")
    if server and re.search(r"\d", server):
        add("low", "Server", "reveals version",
            "Version disclosure helps targeted attacks", "Remove the version or the header")

    if headers.get("x-powered-by"):
        add("low", "X-Powered-By", "reveals stack",
            "Unnecessary technology disclosure", "Remove the header")

    for cookie in cookies:
        name = cookie.split("=", 1)[0]
        lowered = cookie.lower()
        if "secure" not in lowered:
            add("medium", "Set-Cookie %s" % name, "no Secure",
                "Cookie can travel over plain HTTP", "Add Secure")
        if "httponly" not in lowered:
            add("medium", "Set-Cookie %s" % name, "no HttpOnly",
                "JavaScript can read the cookie", "Add HttpOnly")
        if "samesite" not in lowered:
            add("medium", "Set-Cookie %s" % name, "no SameSite",
                "Cookie is sent on cross-site requests", "Add SameSite=Lax or Strict")

    score = 100
    for severity, _, _, _, _ in findings:
        score -= PENALTY[severity]
    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    verdict = "STRONG" if score >= 80 else "MODERATE" if score >= 55 else "WEAK"

    lines = ["**Score: %d/100 (%s) - %s**" % (score, grade, verdict), ""]
    if findings:
        lines.append("| Severity | Header | Status | Why | Recommended |")
        lines.append("| --- | --- | --- | --- | --- |")
        for severity, header, status, why, value in findings:
            lines.append("| %s | %s | %s | %s | %s |" % (severity, header, status, why, value))
    else:
        lines.append("All checked headers are present and well configured.")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
