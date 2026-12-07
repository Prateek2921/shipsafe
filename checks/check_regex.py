#!/usr/bin/env python3
"""Explain a regex, test it, and flag catastrophic backtracking risk.

Usage: python check_regex.py --pattern "^(a+)+$" [--flags i] [--sample "aaaa!"]
Exit codes: 0 ok, 1 high risk, 2 invalid pattern.
"""

import argparse
import re
import sys

FLAGS = {"i": re.I, "m": re.M, "s": re.S, "x": re.X}

def explain(pattern):
    bits = []
    if pattern.startswith("^") and pattern.endswith("$"):
        bits.append("matches the whole string")
    elif pattern.startswith("^"):
        bits.append("must match from the start")
    elif pattern.endswith("$"):
        bits.append("must match to the end")
    if "(" in pattern:
        bits.append("contains groups")
    if "|" in pattern:
        bits.append("allows alternatives")
    if re.search(r"[+*?]|\{\d+,?\d*\}", pattern):
        bits.append("uses repetition")
    if "[" in pattern:
        bits.append("uses character sets")
    if r"\d" in pattern:
        bits.append("matches digits")
    if not bits:
        return "matches the text literally."
    return "Uses: " + ", ".join(bits) + "."


def analyse(pattern):
    warnings = []

    def add(severity, feature, why, fix):
        warnings.append((severity, feature, why, fix))

    if re.search(r"\([^()]*[+*][^()]*\)[+*]", pattern):
        add("high", "Nested quantifier",
            "A repeated group contains a repetition, so the engine can try "
            "exponentially many ways to split the input",
            "Remove the inner repetition or use an atomic group")

    for match in re.finditer(r"\(([^()|]+)\|([^()|]+)\)([+*])", pattern):
        first, second = match.group(1), match.group(2)
        if first.startswith(second) or second.startswith(first):
            add("high", "Overlapping alternation",
                "Both branches can match the same prefix, so a failing suffix "
                "forces every split to be retried",
                "Factor the common prefix out, for example a(?:a|b)*")

    if len(re.findall(r".\*", pattern)) >= 2:
        add("medium", "Repeated .*",
            "Several greedy wildcards make the engine backtrack across the line",
            "Anchor the pattern and use a narrower class")

    if re.search(r"\\[1-9][+*]", pattern):
        add("high", "Quantified backreference",
            "A backreference under a repetition is expensive to backtrack",
            "Capture once and validate the result separately")

    if re.search(r"\([^()]*\)\{(\d+),}", pattern):
        add("medium", "Unbounded group repeat",
            "An open-ended repeat on a group can multiply backtracking",
            "Bound the repeat or validate length before matching")

    return warnings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pattern", required=True)
    parser.add_argument("--flags", default="")
    parser.add_argument("--sample", default=None)
    args = parser.parse_args()

    flags = 0
    for char in args.flags:
        if char not in FLAGS:
            print("Unknown flag %r. Use i, m, s or x." % char)
            return 2
        flags |= FLAGS[char]

    try:
        compiled = re.compile(args.pattern, flags)
    except re.error as exc:
        print("INVALID: %s" % exc)
        return 2

    warnings = analyse(args.pattern)
    high = any(item[0] == "high" for item in warnings)
    verdict = "HIGH RISK" if high else "REVIEW" if warnings else "OK"

    lines = ["**Verdict: %s**" % verdict, ""]
    lines.append("In plain words: " + explain(args.pattern))
    if args.sample is not None:
        match = compiled.search(args.sample)
        if match:
            lines.append("")
            lines.append("Test: matched %r at %d-%d in %r."
                         % (match.group(0), match.start(), match.end(), args.sample))
        else:
            lines.append("")
            lines.append("Test: no match in %r." % args.sample)

    if warnings:
        lines.extend(["", "| Severity | Feature | Why it backtracks | Safer form |",
                      "| --- | --- | --- | --- |"])
        for severity, feature, why, fix in warnings:
            lines.append("| %s | %s | %s | %s |" % (severity, feature, why, fix))
    else:
        lines.extend(["", "No catastrophic-backtracking pattern found."])

    lines.extend(["", "Static check only. Put a timeout on any regex that runs "
                      "against untrusted input."])
    print("\n".join(lines))
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
