#!/usr/bin/env python3
"""Audit static HTML for WCAG 2.2 AA failures that markup can prove.

Usage: python audit_html.py --file page.html
Exit codes: 0 report produced, 2 unreadable file.
"""

import argparse
import sys
from html.parser import HTMLParser

SKIP_INPUTS = {"hidden", "submit", "button", "reset", "image"}
HEADINGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
PENALTY = {"high": 12, "medium": 6}


class Audit(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.findings = []
        self.lang = None
        self.ids = {}
        self.labels_for = set()
        self.headings = []
        self.viewport = ""
        self.open_link = None
        self.open_button = None

    def add(self, severity, line, element, issue, wcag, fix):
        self.findings.append((severity, line, element, issue, wcag, fix))

    def handle_starttag(self, tag, attrs):
        attributes = {key: (value or "") for key, value in attrs}
        line = self.getpos()[0]

        if tag == "html":
            self.lang = attributes.get("lang")
        elif tag == "img":
            if "alt" not in attributes:
                self.add("high", line, "img", "Image has no alt attribute", "1.1.1",
                         "Add alt text, or alt=\"\" if decorative")
        elif tag == "input":
            if attributes.get("type", "text").lower() not in SKIP_INPUTS:
                name = (attributes.get("aria-label") or attributes.get("aria-labelledby")
                        or attributes.get("title") or attributes.get("id"))
                if not name or (name not in self.labels_for
                                and not attributes.get("aria-label")
                                and not attributes.get("aria-labelledby")
                                and not attributes.get("title")):
                    self.add("high", line, "input", "Form input has no label", "3.3.2",
                             "Add a label with for=, or aria-label")
        elif tag == "label":
            if attributes.get("for"):
                self.labels_for.add(attributes["for"])
        elif tag == "a":
            self.open_link = {"line": line, "attrs": attributes, "text": 0}
        elif tag == "button":
            self.open_button = {"line": line, "attrs": attributes, "text": 0}
        elif tag == "iframe":
            if not attributes.get("title"):
                self.add("medium", line, "iframe", "Frame has no title", "4.1.2",
                         "Add a title that names the content")
        elif tag == "meta" and attributes.get("name", "").lower() == "viewport":
            self.viewport = attributes.get("content", "")
        elif tag in HEADINGS:
            self.headings.append((line, tag))
        elif tag == "table":
            pass

        if attributes.get("id"):
            self.ids.setdefault(attributes["id"], []).append(line)
        tabindex = attributes.get("tabindex")
        if tabindex and tabindex.lstrip("-").isdigit() and int(tabindex) > 0:
            self.add("medium", line, tag, "Positive tabindex breaks focus order", "2.4.3",
                     "Use tabindex=\"0\" or reorder the DOM")

    def handle_data(self, data):
        text = data.strip()
        if not text:
            return
        if self.open_link is not None:
            self.open_link["text"] += len(text)
        if self.open_button is not None:
            self.open_button["text"] += len(text)

    def handle_endtag(self, tag):
        if tag == "a" and self.open_link is not None:
            item = self.open_link
            self.open_link = None
            if item["text"] == 0 and not item["attrs"].get("aria-label"):
                self.add("high", item["line"], "a", "Link has no text", "2.4.4",
                         "Add link text or an aria-label")
        if tag == "button" and self.open_button is not None:
            item = self.open_button
            self.open_button = None
            if item["text"] == 0 and not item["attrs"].get("aria-label"):
                self.add("high", item["line"], "button", "Button has no text", "4.1.2",
                         "Add button text or an aria-label")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    args = parser.parse_args()
    try:
        with open(args.file, "r", encoding="utf-8", errors="replace") as handle:
            html = handle.read()
    except OSError as exc:
        print("Could not read %s: %s" % (args.file, exc))
        return 2

    audit = Audit()
    audit.feed(html)

    if not audit.lang:
        audit.add("high", 1, "html", "Page language is not set", "3.1.1",
                  "Add lang=\"en\" or the correct language code")

    viewport = audit.viewport.lower()
    if "user-scalable=no" in viewport or "user-scalable=0" in viewport:
        audit.add("high", 1, "meta viewport", "Zoom is disabled", "1.4.4",
                  "Remove user-scalable=no")
    else:
        numbers = [part.split("=")[-1] for part in viewport.split(",") if "maximum-scale" in part]
        if numbers and numbers[0].strip().replace(".", "").isdigit() and float(numbers[0]) < 2:
            audit.add("high", 1, "meta viewport", "Maximum zoom is below 2x", "1.4.4",
                      "Remove maximum-scale or set it to 5")

    for value, lines in audit.ids.items():
        if len(lines) > 1:
            audit.add("medium", lines[0], "id", "Duplicate id '%s'" % value, "4.1.1",
                      "Make every id unique")

    levels = [HEADINGS[tag] for _, tag in audit.headings]
    if not levels:
        audit.add("medium", 1, "headings", "Page has no headings", "1.3.1",
                  "Add an h1 and section headings")
    else:
        if 1 not in levels:
            audit.add("medium", audit.headings[0][0], "headings", "Page has no h1", "1.3.1",
                      "Add one h1 that names the page")
        for index in range(1, len(levels)):
            if levels[index] - levels[index - 1] > 1:
                line = audit.headings[index][0]
                audit.add("medium", line, "headings", "Heading level skipped", "1.3.1",
                          "Use the next heading level, not a jump")

    score = 100
    for severity, _, _, _, _, _ in audit.findings:
        score -= PENALTY.get(severity, 2)
    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    high = sum(1 for item in audit.findings if item[0] == "high")
    verdict = "FAIL" if high else "WARN" if audit.findings else "PASS"

    lines = ["**Verdict: %s** | Score: %d/100 (%s)" % (verdict, score, grade), ""]
    if audit.findings:
        lines.append("| Line | Severity | Element | Issue | WCAG | Fix |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for severity, line, element, issue, wcag, fix in sorted(audit.findings):
            lines.append("| %d | %s | %s | %s | %s | %s |"
                         % (line, severity, element, issue, wcag, fix))
    else:
        lines.append("No markup-level WCAG failures found.")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
