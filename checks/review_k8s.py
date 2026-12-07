#!/usr/bin/env python3
"""Review Kubernetes workloads (JSON) for container security risks.

Usage: python review_k8s.py --file manifests.json
Exit codes: 0 no critical/high risk, 1 critical/high found, 2 invalid input.
"""

import argparse
import json
import sys

WEIGHT = {"critical": 25, "high": 12, "medium": 6, "low": 3}
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE"}


def pod_specs(item):
    kind = item.get("kind", "")
    name = (item.get("metadata") or {}).get("name", "unnamed")
    if kind == "Pod":
        return [(name, item.get("spec") or {})]
    if kind == "CronJob":
        template = (((item.get("spec") or {}).get("jobTemplate") or {})
                    .get("spec") or {}).get("template") or {}
        return [(name, template.get("spec") or {})] if template else []
    template = ((item.get("spec") or {}).get("template") or {})
    if template:
        return [(name, template.get("spec") or {})]
    return []


def image_is_latest(image):
    if not image:
        return True
    last = image.split("/")[-1]
    return ":" not in last or last.endswith(":latest")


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

    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("items"), list):
        items = data["items"]
    elif isinstance(data, dict):
        items = [data]
    else:
        print("Expected a Kubernetes object, a List, or an array of objects.")
        return 2

    findings = []

    def add(workload, container, severity, issue, fix):
        findings.append((workload, container, severity, issue, fix))

    for item in items:
        if not isinstance(item, dict):
            continue
        for workload, spec in pod_specs(item):
            if spec.get("hostNetwork"):
                add(workload, "-", "high", "hostNetwork is enabled",
                    "Remove hostNetwork unless the workload is a network agent")
            if spec.get("hostPID"):
                add(workload, "-", "high", "hostPID is enabled",
                    "Remove hostPID; it exposes every process on the node")
            if spec.get("hostIPC"):
                add(workload, "-", "high", "hostIPC is enabled",
                    "Remove hostIPC unless shared memory is required")
            for volume in spec.get("volumes") or []:
                if isinstance(volume, dict) and volume.get("hostPath"):
                    add(workload, "-", "high", "hostPath volume mounted",
                        "Use a PersistentVolume or emptyDir instead")

            pod_sc = spec.get("securityContext") or {}
            for container in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                if not isinstance(container, dict):
                    continue
                name = container.get("name", "container")
                sc = container.get("securityContext") or {}

                if sc.get("privileged") is True:
                    add(workload, name, "critical", "privileged container",
                        "Set privileged: false and add only the capabilities needed")
                for capability in sc.get("capabilities", {}).get("add", []) or []:
                    if str(capability).upper() in DANGEROUS_CAPS:
                        add(workload, name, "critical",
                            "Adds capability %s" % capability,
                            "Drop ALL, then add only the specific capability required")
                if sc.get("allowPrivilegeEscalation") is True:
                    add(workload, name, "high", "allowPrivilegeEscalation is true",
                        "Set it to false")
                elif "allowPrivilegeEscalation" not in sc:
                    add(workload, name, "medium", "allowPrivilegeEscalation is not set",
                        "Set it to false explicitly")

                run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
                run_as_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
                if run_as_user == 0:
                    add(workload, name, "high", "Runs as UID 0",
                        "Set runAsUser to a non-zero UID")
                elif run_as_non_root is not True:
                    add(workload, name, "high", "runAsNonRoot is not enforced",
                        "Set runAsNonRoot: true and runAsUser to a non-zero UID")

                if image_is_latest(container.get("image", "")):
                    add(workload, name, "medium", "Image tag is missing or latest",
                        "Pin a version or digest")

                limits = (container.get("resources") or {}).get("limits") or {}
                if "cpu" not in limits or "memory" not in limits:
                    add(workload, name, "medium", "CPU or memory limit missing",
                        "Set requests and limits for both")

                if sc.get("readOnlyRootFilesystem") is False:
                    add(workload, name, "low", "Root filesystem is writable",
                        "Set readOnlyRootFilesystem: true and mount writable paths")

    seen = set()
    unique = []
    for finding in findings:
        key = (finding[0], finding[1], finding[3])
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    counts = {level: sum(1 for item in unique if item[2] == level)
              for level in ("critical", "high", "medium", "low")}
    score = max(0, 100 - sum(WEIGHT[item[2]] for item in unique))
    verdict = "BLOCK" if counts["critical"] else "REVIEW" if counts["high"] else "PASS"

    lines = ["**Verdict: %s** | Score: %d/100" % (verdict, score), "",
             "Critical: %d | High: %d | Medium: %d | Low: %d"
             % (counts["critical"], counts["high"], counts["medium"], counts["low"]), ""]
    if unique:
        lines.append("| Workload | Container | Severity | Issue | Fix |")
        lines.append("| --- | --- | --- | --- | --- |")
        for workload, container, severity, issue, fix in unique:
            lines.append("| %s | %s | %s | %s | %s |"
                         % (workload, container, severity, issue, fix))
    else:
        lines.append("No findings. Admission policies and image contents are still unchecked.")
    print("\n".join(lines))
    return 1 if (counts["critical"] or counts["high"]) else 0


if __name__ == "__main__":
    sys.exit(main())
