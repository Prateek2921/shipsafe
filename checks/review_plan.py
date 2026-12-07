#!/usr/bin/env python3
"""Review a Terraform plan JSON for risky infrastructure changes.

Usage: python review_plan.py --file plan.json
Exit codes: 0 no critical/high risk, 1 critical/high found, 2 invalid plan.
"""

import argparse
import json
import sys

STATEFUL = (
    "aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_ebs_volume",
    "aws_efs_file_system", "aws_dynamodb_table", "aws_redshift_cluster",
    "google_sql_database_instance", "google_storage_bucket",
    "azurerm_storage_account", "azurerm_mssql_server",
    "azurerm_postgresql_server", "kubernetes_persistent_volume_claim",
    "aws_elasticache_cluster",
)
TRAFFIC = ("dns_record", "aws_lb", "aws_alb", "cloudfront_distribution",
           "google_compute_url_map")
SENSITIVE_PORTS = {22, 3389, 3306, 5432, 6379, 9200, 27017}


def is_stateful(resource_type):
    return any(marker in resource_type for marker in STATEFUL)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True)
    args = parser.parse_args()
    try:
        with open(args.file, "r", encoding="utf-8-sig") as handle:
            plan = json.load(handle)
    except Exception as exc:  # noqa: BLE001
        print("Could not read plan: %s" % exc)
        return 2

    changes = plan.get("resource_changes")
    if not isinstance(changes, list):
        print("Not a Terraform plan: no resource_changes. Run "
              "terraform show -json tfplan > plan.json first.")
        return 2

    findings = []

    def add(address, action, severity, why, fix):
        findings.append((address, action, severity, why, fix))

    for change in changes:
        resource = change.get("change") or {}
        actions = resource.get("actions") or []
        if actions in (["no-op"], ["read"]):
            continue
        address = change.get("address", "unknown")
        resource_type = change.get("type", "")
        after = resource.get("after") or {}
        before = resource.get("before") or {}
        replacing = "delete" in actions and "create" in actions

        if "delete" in actions:
            if is_stateful(resource_type):
                add(address, "replace" if replacing else "delete", "critical",
                    "Stateful resource loses its data",
                    "Snapshot and confirm a restore path before applying")
            elif any(marker in resource_type for marker in TRAFFIC):
                add(address, "delete", "medium",
                    "Traffic routing changes at apply time",
                    "Lower DNS TTL and keep the old target until the switch")
            else:
                add(address, "replace" if replacing else "delete", "high",
                    "Resource is destroyed, not updated",
                    "Confirm it is stateless or recreate it explicitly")

        ingress_rules = after.get("ingress") or []
        if not isinstance(ingress_rules, list):
            ingress_rules = []
        for rule in ingress_rules:
            if not isinstance(rule, dict):
                continue
            cidrs = rule.get("cidr_blocks") or []
            if "0.0.0.0/0" not in cidrs and "::/0" not in cidrs:
                continue
            from_port = rule.get("from_port")
            to_port = rule.get("to_port")
            if isinstance(from_port, int) and isinstance(to_port, int):
                exposed = {port for port in SENSITIVE_PORTS if from_port <= port <= to_port}
            else:
                exposed = set()
            if exposed:
                add(address, "update", "critical",
                    "Open to the internet on %s" % ", ".join(map(str, sorted(exposed))),
                    "Restrict the CIDR to known addresses or use a bastion")

        acl = after.get("acl")
        if acl in ("public-read", "public-read-write"):
            add(address, "update", "critical",
                "Bucket or object is publicly readable",
                "Remove the public ACL and enable public access block")

        policy = after.get("policy")
        if isinstance(policy, str) and ('"Action": "*"' in policy or '"Resource": "*"' in policy):
            add(address, "update", "high",
                "IAM policy grants wildcard action or resource",
                "Scope the policy to the exact actions and ARNs needed")

        for key in ("encrypted", "storage_encrypted"):
            if before.get(key) is True and after.get(key) is False:
                add(address, "update", "high",
                    "%s is being turned off" % key,
                    "Keep encryption on; re-encrypt instead of disabling it")

        if before.get("deletion_protection") is True and after.get("deletion_protection") is False:
            add(address, "update", "high",
                "Deletion protection is being removed",
                "Keep it on for stateful resources")

    critical = sum(1 for item in findings if item[2] == "critical")
    high = sum(1 for item in findings if item[2] == "high")
    medium = sum(1 for item in findings if item[2] == "medium")
    verdict = "BLOCK" if critical else "REVIEW" if high else "SAFE"

    lines = ["**Verdict: %s**" % verdict, "",
             "Critical: %d | High: %d | Medium: %d" % (critical, high, medium), ""]
    if findings:
        lines.append("| Address | Action | Severity | Risk | What to do |")
        lines.append("| --- | --- | --- | --- | --- |")
        for address, action, severity, why, fix in findings:
            lines.append("| %s | %s | %s | %s | %s |" % (address, action, severity, why, fix))
    else:
        lines.append("No risky changes matched the rules.")

    destroyed = [item[0] for item in findings
                 if item[1] in ("delete", "replace")
                 and item[3] not in ("Traffic routing changes at apply time",)]
    if destroyed:
        lines.extend(["", "## Will be destroyed or replaced", ""])
        for address in sorted(set(destroyed)):
            lines.append("- %s" % address)
    print("\n".join(lines))
    return 1 if (critical or high) else 0


if __name__ == "__main__":
    sys.exit(main())
