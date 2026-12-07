#!/usr/bin/env python3
"""Compare two OpenAPI 3 JSON specs and report breaking changes.

Usage:
    python diff_openapi.py --old old.json --new new.json [--format md|json]

Exit codes: 0 = no breaking changes, 1 = breaking changes found, 2 = invalid input.
"""

import argparse
import json
import sys

METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")


def load_spec(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            spec = json.load(handle)
    except Exception as exc:  # noqa: BLE001 - report any read/parse failure
        raise SystemExit("Could not read %s: %s" % (path, exc)) from exc
    version = str(spec.get("openapi", ""))
    if not version.startswith("3."):
        raise SystemExit(
            "%s is not OpenAPI 3.x (found %r). Convert Swagger 2.0 first."
            % (path, version or "no openapi field")
        )
    return spec


def deref(spec, node, depth=0):
    if depth > 30 or not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if not ref or not ref.startswith("#/"):
        return node
    current = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict):
            return {}
        current = current.get(part, {})
    return deref(spec, current, depth + 1)


class Report:
    def __init__(self):
        self.findings = []

    def add(self, severity, endpoint, change, why, action):
        self.findings.append(
            {
                "severity": severity,
                "endpoint": endpoint,
                "change": change,
                "why": why,
                "action": action,
            }
        )

    def count(self, severity):
        return sum(1 for item in self.findings if item["severity"] == severity)

    def verdict(self):
        if self.count("Breaking"):
            return "BREAKING"
        if self.count("Risky"):
            return "RISKY"
        return "SAFE"


def norm_type(value):
    kind = value.get("type")
    if isinstance(kind, list):
        return tuple(sorted(kind))
    return kind


def diff_schema(old_spec, new_spec, old, new, where, direction, report, endpoint):
    old = deref(old_spec, old)
    new = deref(new_spec, new)
    if not isinstance(old, dict) or not isinstance(new, dict):
        return

    if old and not new:
        return

    old_type, new_type = norm_type(old), norm_type(new)
    if old_type and new_type and old_type != new_type:
        report.add(
            "Breaking", endpoint, "Type changed at %s" % where,
            "%s became %s" % (old_type, new_type),
            "Keep the old type or version the endpoint",
        )

    old_enum, new_enum = old.get("enum"), new.get("enum")
    if isinstance(old_enum, list) and isinstance(new_enum, list):
        removed = [value for value in old_enum if value not in new_enum]
        added = [value for value in new_enum if value not in old_enum]
        if removed:
            report.add(
                "Breaking", endpoint, "Enum narrowed at %s" % where,
                "Removed values: %s" % ", ".join(map(str, removed)),
                "Keep the removed values or bump the major version",
            )
        elif added:
            report.add(
                "Safe", endpoint, "Enum widened at %s" % where,
                "Added values: %s" % ", ".join(map(str, added)),
                "No client change needed",
            )

    if old.get("nullable") is False and new.get("nullable") is True:
        report.add("Safe", endpoint, "Now nullable at %s" % where,
                   "More permissive", "No client change needed")
    if old.get("nullable") is True and new.get("nullable") is False:
        report.add("Breaking", endpoint, "No longer nullable at %s" % where,
                   "Previously valid nulls are rejected",
                   "Keep nullable or version the endpoint")

    for key, tighter in (
        ("minLength", lambda a, b: b > a),
        ("minimum", lambda a, b: b > a),
        ("maxLength", lambda a, b: b < a),
        ("maximum", lambda a, b: b < a),
    ):
        if key in old and key in new and tighter(old[key], new[key]):
            report.add(
                "Breaking", endpoint, "Constraint tightened at %s" % where,
                "%s changed from %s to %s" % (key, old[key], new[key]),
                "Relax the constraint or version the endpoint",
            )

    if "pattern" in old and "pattern" in new and old["pattern"] != new["pattern"]:
        report.add("Breaking", endpoint, "Pattern changed at %s" % where,
                   "Existing values may no longer match",
                   "Keep the old pattern or version the endpoint")

    if old.get("additionalProperties") is not False and new.get("additionalProperties") is False:
        report.add("Breaking", endpoint, "Additional properties forbidden at %s" % where,
                   "Unknown fields now fail validation",
                   "Allow additional properties or version the endpoint")

    old_props = old.get("properties") or {}
    new_props = new.get("properties") or {}
    new_required = set(new.get("required") or [])

    for name, old_prop in old_props.items():
        if name not in new_props:
            if direction == "response":
                report.add("Breaking", endpoint, "Response field removed at %s.%s" % (where, name),
                           "Clients read this field",
                           "Keep the field or version the endpoint")
            else:
                report.add("Safe", endpoint, "Request field removed at %s.%s" % (where, name),
                           "Servers ignore unknown request fields",
                           "No client change needed")
        else:
            diff_schema(old_spec, new_spec, old_prop, new_props[name], "%s.%s" % (where, name),
                        direction, report, endpoint)

    for name, new_prop in new_props.items():
        if name in old_props:
            continue
        if direction == "request" and name in new_required:
            report.add("Breaking", endpoint, "New required request field at %s.%s" % (where, name),
                       "Existing payloads omit it and fail validation",
                       "Make it optional or version the endpoint")
        else:
            report.add("Safe", endpoint, "New field at %s.%s" % (where, name),
                       "Additive change", "No client change needed")

    old_required = set(old.get("required") or [])
    if direction == "request":
        for name in new_required - old_required:
            if name in old_props:
                report.add("Breaking", endpoint, "Field became required at %s.%s" % (where, name),
                           "Existing payloads omit it",
                           "Make it optional or version the endpoint")
    else:
        for name in old_required - new_required:
            if name not in new_props:
                continue
            report.add("Breaking", endpoint, "Response field no longer guaranteed at %s.%s" % (where, name),
                       "Clients assume it is always present",
                       "Keep it required or version the endpoint")

    if isinstance(old.get("items"), dict) and isinstance(new.get("items"), dict):
        diff_schema(old_spec, new_spec, old["items"], new["items"], "%s[]" % where,
                    direction, report, endpoint)


def effective_params(spec, path_item, operation):
    params = {}
    for source in (path_item.get("parameters") or [], operation.get("parameters") or []):
        for raw in source:
            param = deref(spec, raw)
            key = (param.get("name"), param.get("in"))
            if key[0]:
                params[key] = param
    return params


def diff_params(old_spec, new_spec, old_params, new_params, endpoint, report):
    for key, old_param in old_params.items():
        name, location = key
        label = "%s parameter '%s'" % (location, name)
        if key not in new_params:
            report.add("Risky", endpoint, "Removed %s" % label,
                       "Clients still send it; it may be rejected or ignored",
                       "Deprecate it first and keep accepting it")
            continue
        new_param = new_params[key]
        if not old_param.get("required") and new_param.get("required"):
            report.add("Breaking", endpoint, "%s became required" % label,
                       "Existing calls omit it", "Make it optional or version the endpoint")
        diff_schema(old_spec, new_spec, old_param.get("schema") or {},
                    new_param.get("schema") or {}, label, "request", report, endpoint)

    for key, new_param in new_params.items():
        if key in old_params:
            continue
        name, location = key
        label = "%s parameter '%s'" % (location, name)
        if new_param.get("required"):
            report.add("Breaking", endpoint, "Added required %s" % label,
                       "Existing calls omit it", "Make it optional or version the endpoint")
        else:
            report.add("Safe", endpoint, "Added optional %s" % label,
                       "Additive change", "No client change needed")


def diff_request_body(old_spec, new_spec, old_op, new_op, endpoint, report):
    old_body = deref(old_spec, old_op.get("requestBody") or {})
    new_body = deref(new_spec, new_op.get("requestBody") or {})
    if old_body and not new_body:
        report.add("Breaking", endpoint, "Request body removed",
                   "Clients sending a body may now be rejected",
                   "Keep accepting the body or version the endpoint")
        return
    if not old_body and not new_body:
        return
    if not old_body.get("required") and new_body.get("required"):
        report.add("Breaking", endpoint, "Request body became required",
                   "Empty-body calls fail", "Make it optional or version the endpoint")

    old_media = old_body.get("content") or {}
    new_media = new_body.get("content") or {}
    for media_type, old_media_obj in old_media.items():
        if media_type not in new_media:
            report.add("Breaking", endpoint, "Request media type %s removed" % media_type,
                       "Clients sending it fail", "Keep accepting it or version the endpoint")
            continue
        diff_schema(old_spec, new_spec, old_media_obj.get("schema") or {},
                    new_media[media_type].get("schema") or {},
                    "requestBody", "request", report, endpoint)


def diff_responses(old_spec, new_spec, old_op, new_op, endpoint, report):
    old_responses = old_op.get("responses") or {}
    new_responses = new_op.get("responses") or {}
    for status, old_response in old_responses.items():
        old_response = deref(old_spec, old_response)
        if status not in new_responses:
            report.add("Breaking", endpoint, "Response %s removed" % status,
                       "Clients handling it break", "Keep the status or version the endpoint")
            continue
        new_response = deref(new_spec, new_responses[status])
        old_media = old_response.get("content") or {}
        new_media = new_response.get("content") or {}
        for media_type, old_media_obj in old_media.items():
            if media_type not in new_media:
                report.add("Breaking", endpoint,
                           "Response media type %s removed from %s" % (media_type, status),
                           "Clients parsing it fail", "Keep it or version the endpoint")
                continue
            diff_schema(old_spec, new_spec, old_media_obj.get("schema") or {},
                        new_media[media_type].get("schema") or {},
                        "response %s" % status, "response", report, endpoint)


def security_names(requirements):
    names = set()
    for requirement in requirements or []:
        if isinstance(requirement, dict):
            names.update(requirement.keys())
    return names


def diff_security(old_spec, new_spec, old_op, new_op, endpoint, report):
    old_requirements = old_op.get("security", old_spec.get("security", []))
    new_requirements = new_op.get("security", new_spec.get("security", []))
    old_names = security_names(old_requirements)
    new_names = security_names(new_requirements)
    added = new_names - old_names
    if added:
        report.add("Breaking", endpoint, "New security requirement: %s" % ", ".join(sorted(added)),
                   "Unchanged clients do not send the new credential",
                   "Make it optional, or announce and version the change")
    removed = old_names - new_names
    if removed:
        report.add("Safe", endpoint, "Security requirement removed: %s" % ", ".join(sorted(removed)),
                   "More permissive", "No client change needed")


def compare(old_spec, new_spec):
    report = Report()
    old_paths = old_spec.get("paths") or {}
    new_paths = new_spec.get("paths") or {}

    for path, old_path_item in old_paths.items():
        if path not in new_paths:
            report.add("Breaking", "ALL %s" % path, "Path removed",
                       "Every client calling it gets 404",
                       "Keep the path or announce a deprecation window")
            continue
        new_path_item = new_paths[path]
        for method in METHODS:
            old_op = old_path_item.get(method)
            if not isinstance(old_op, dict):
                continue
            endpoint = "%s %s" % (method.upper(), path)
            new_op = new_path_item.get(method)
            if not isinstance(new_op, dict):
                report.add("Breaking", endpoint, "Method removed",
                           "Clients get 405", "Keep the method or version the API")
                continue
            if not old_op.get("deprecated") and new_op.get("deprecated"):
                report.add("Risky", endpoint, "Operation deprecated",
                           "Still works, but removal is signaled",
                           "Tell consumers and set a removal date")
            diff_params(
                old_spec,
                new_spec,
                effective_params(old_spec, old_path_item, old_op),
                effective_params(new_spec, new_path_item, new_op),
                endpoint,
                report,
            )
            diff_request_body(old_spec, new_spec, old_op, new_op, endpoint, report)
            diff_responses(old_spec, new_spec, old_op, new_op, endpoint, report)
            diff_security(old_spec, new_spec, old_op, new_op, endpoint, report)

    for path, new_path_item in new_paths.items():
        for method in METHODS:
            if not isinstance(new_path_item.get(method), dict):
                continue
            if not isinstance((old_paths.get(path) or {}).get(method), dict):
                report.add("Safe", "%s %s" % (method.upper(), path), "New endpoint",
                           "Additive change", "No client change needed")
    return report


def migration_notes(report):
    notes = []
    for item in report.findings:
        if item["severity"] == "Breaking":
            notes.append("%s: %s - %s" % (item["endpoint"], item["change"], item["action"]))
    if not notes:
        notes.append("No migration needed. Deploy as usual.")
    return notes


def render_markdown(old_spec, new_spec, report):
    old_version = (old_spec.get("info") or {}).get("version", "unknown")
    new_version = (new_spec.get("info") or {}).get("version", "unknown")
    lines = [
        "# API breaking-change report",
        "",
        "Old spec version: %s" % old_version,
        "New spec version: %s" % new_version,
        "",
        "**Verdict: %s**" % report.verdict(),
        "",
        "Breaking: %d | Risky: %d | Safe: %d"
        % (report.count("Breaking"), report.count("Risky"), report.count("Safe")),
        "",
    ]

    for severity, title in (
        ("Breaking", "Breaking changes"),
        ("Risky", "Risky changes"),
        ("Safe", "Safe changes"),
    ):
        items = [item for item in report.findings if item["severity"] == severity]
        lines.append("## %s" % title)
        lines.append("")
        if not items:
            lines.append("None.")
            lines.append("")
            continue
        lines.append("| Endpoint | Change | Why | What to do |")
        lines.append("| --- | --- | --- | --- |")
        for item in items:
            lines.append(
                "| %s | %s | %s | %s |"
                % (item["endpoint"], item["change"], item["why"], item["action"])
            )
        lines.append("")

    lines.append("## Migration notes")
    lines.append("")
    for index, note in enumerate(migration_notes(report), 1):
        lines.append("%d. %s" % (index, note))
    lines.append("")

    if report.count("Breaking"):
        bump = "Major - breaking changes require a new version"
    elif report.count("Risky"):
        bump = "Minor - behavior may change for some clients"
    else:
        bump = "Patch - additive only"
    lines.append("## Suggested version bump")
    lines.append("")
    lines.append(bump)
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Compare two OpenAPI 3 JSON specs.")
    parser.add_argument("--old", required=True, help="previous OpenAPI 3 JSON file")
    parser.add_argument("--new", required=True, help="new OpenAPI 3 JSON file")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    args = parser.parse_args()

    old_spec = load_spec(args.old)
    new_spec = load_spec(args.new)
    report = compare(old_spec, new_spec)

    if args.format == "json":
        print(json.dumps(
            {
                "verdict": report.verdict(),
                "counts": {
                    "breaking": report.count("Breaking"),
                    "risky": report.count("Risky"),
                    "safe": report.count("Safe"),
                },
                "findings": report.findings,
                "migration_notes": migration_notes(report),
            },
            indent=2,
        ))
    else:
        print(render_markdown(old_spec, new_spec, report))

    return 1 if report.count("Breaking") else 0


if __name__ == "__main__":
    sys.exit(main())
