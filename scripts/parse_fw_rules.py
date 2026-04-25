"""
parse_fw_rules.py
-----------------
Parses pfSense XML configuration exports and checks for common
security hardening gaps. Outputs structured findings to console and CSV.

Checks performed:
  - Overly permissive rules (src=any AND dst=any)
  - Open management ports on WAN interface
  - Rules with logging disabled
  - Missing default-deny at end of ruleset

Controls: NIST SP 800-82 SC-7, CM-7 | CIS Controls 12.4, 9.2
"""

import xml.etree.ElementTree as ET
import csv
import argparse
from datetime import datetime

RISKY_PORTS = {"22": "SSH", "23": "Telnet", "3389": "RDP", "80": "HTTP", "8080": "HTTP-ALT"}
WAN_INTERFACES = {"wan", "opt1", "outside"}

CONTROLS = {
    "permissive": "NIST SC-7, CM-7 | CIS 12.4",
    "mgmt_port":  "NIST SC-7, AC-17 | CIS 9.2, 11.3",
    "no_logging": "NIST AU-2, AU-12 | CIS 6.2",
    "no_deny_all": "NIST SC-7(5), AC-4 | CIS 12.4",
}


def parse_rules(xml_path: str):
    """Extract firewall rules from pfSense XML config."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    rules = []
    for rule in root.findall(".//filter/rule"):
        rules.append({
            "interface": (rule.findtext("interface") or "").lower(),
            "action":    (rule.findtext("type") or "pass").lower(),
            "src":       rule.findtext("source/address") or "any",
            "dst":       rule.findtext("destination/address") or "any",
            "dst_port":  rule.findtext("destination/port") or "any",
            "log":       rule.find("log") is not None,
            "descr":     rule.findtext("descr") or "",
        })
    return rules


def audit_rules(rules):
    findings = []

    has_deny_all = any(
        r["action"] == "block"
        and r["src"] in ("any", "0.0.0.0/0")
        and r["dst"] in ("any", "0.0.0.0/0")
        for r in rules
    )

    for idx, rule in enumerate(rules):
        # Overly permissive
        if rule["src"] in ("any", "0.0.0.0/0") and rule["dst"] in ("any", "0.0.0.0/0") and rule["action"] == "pass":
            findings.append({
                "severity": "HIGH",
                "check": "Overly Permissive Rule",
                "detail": f"Rule #{idx+1} ({rule['descr'] or 'unnamed'}): src=any dst=any ALLOW",
                "controls": CONTROLS["permissive"],
            })

        # Management port on WAN
        if rule["interface"] in WAN_INTERFACES and rule["action"] == "pass" and rule["dst_port"] in RISKY_PORTS:
            svc = RISKY_PORTS[rule["dst_port"]]
            findings.append({
                "severity": "CRITICAL" if rule["dst_port"] == "23" else "HIGH",
                "check": "Management Port Exposed on WAN",
                "detail": f"Rule #{idx+1}: {svc} (port {rule['dst_port']}) allowed from WAN interface",
                "controls": CONTROLS["mgmt_port"],
            })

        # Logging disabled on ALLOW rule
        if rule["action"] == "pass" and not rule["log"]:
            findings.append({
                "severity": "LOW",
                "check": "Logging Disabled",
                "detail": f"Rule #{idx+1} ({rule['descr'] or 'unnamed'}): ALLOW rule missing log flag",
                "controls": CONTROLS["no_logging"],
            })

    # No default-deny
    if not has_deny_all:
        findings.append({
            "severity": "CRITICAL",
            "check": "Missing Default-Deny Policy",
            "detail": "No explicit block-all rule found. Traffic may be implicitly permitted.",
            "controls": CONTROLS["no_deny_all"],
        })

    return findings


def print_findings(findings):
    print(f"\n{'='*70}")
    print(f"  pfSense Hardening Audit — {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"{'='*70}\n")
    for f in findings:
        print(f"[{f['severity']:<8}] {f['check']}")
        print(f"           {f['detail']}")
        print(f"           Controls: {f['controls']}\n")
    print(f"Total findings: {len(findings)}")


def export_csv(findings, output_path):
    if not findings:
        return
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["severity", "check", "detail", "controls"])
        writer.writeheader()
        writer.writerows(findings)
    print(f"\n[+] Report saved to: {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="pfSense Firewall Configuration Hardening Checker")
    parser.add_argument("--config", required=True, help="Path to pfSense XML config export")
    parser.add_argument("--output", default="reports/hardening_report.csv", help="Output CSV path")
    args = parser.parse_args()

    rules = parse_rules(args.config)
    print(f"[*] Loaded {len(rules)} firewall rules from {args.config}")
    findings = audit_rules(rules)
    print_findings(findings)
    export_csv(findings, args.output)
