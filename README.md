# Network Device Configuration Hardening Lab

**Python · pfSense · Linux · PowerShell · NIST SP 800-82 · CIS Controls**

A homelab project simulating network device hardening workflows — reviewing firewall, VPN, DNS, and DHCP configurations for security gaps, and generating structured remediation recommendations aligned with **NIST SP 800-82** (industrial/critical infrastructure) and **CIS Controls**.

> Designed to demonstrate skills relevant to securing critical network infrastructure (fiber, telecom, OT/ICS environments).

---

## Lab Environment

| Component | Details |
|---|---|
| Firewall | pfSense 2.7 (VirtualBox VM) |
| Endpoints | Ubuntu 22.04 LTS, Windows Server 2022 |
| Networking | Internal host-only network + NAT |
| Scripting | Python 3.11, PowerShell 7 |

---

## Project Structure

```
network-hardening-lab/
├── scripts/
│   ├── parse_fw_rules.py        # Parse pfSense XML config, flag gaps
│   ├── check_vpn_config.py      # Review IPsec/VPN settings
│   ├── dns_dhcp_audit.py        # Check DNS/DHCP hardening settings
│   └── generate_report.ps1      # PowerShell scheduled report generator
├── configs/
│   ├── baseline/
│   │   └── pfsense_baseline.xml # Hardened baseline config snapshot
│   └── sample_config.xml        # Sample pfSense export for testing
├── docs/
│   ├── HARDENING_GUIDE.md       # Step-by-step hardening procedures
│   └── CONTROLS_MAPPING.md      # Finding → NIST SP 800-82 / CIS mapping
├── reports/
│   └── sample_hardening_report.csv
└── README.md
```

---

## Scripts Overview

### `parse_fw_rules.py`
Parses pfSense XML config exports and checks for:
- Overly permissive rules (src/dst = any)
- Open management ports on WAN interface
- Rules missing logging enabled
- Missing default-deny at end of ruleset

```bash
python scripts/parse_fw_rules.py --config configs/sample_config.xml
```

### `check_vpn_config.py`
Reviews IPsec Phase 1/2 settings for:
- Weak encryption (DES, 3DES, MD5)
- IKEv1 usage (recommend IKEv2)
- Missing PFS (Perfect Forward Secrecy)

```bash
python scripts/check_vpn_config.py --config configs/sample_config.xml
```

### `dns_dhcp_audit.py`
Checks DNS and DHCP server settings for:
- DNS over unencrypted channels (no DNS-over-TLS)
- DHCP without snooping / static binding for critical devices
- Open recursive DNS resolvers

```bash
python scripts/dns_dhcp_audit.py --config configs/sample_config.xml
```

### `generate_report.ps1`
Scheduled PowerShell script that runs all Python audits and aggregates findings into a timestamped CSV for IT/Infrastructure teams.

```powershell
.\scripts\generate_report.ps1 -ConfigPath "configs\sample_config.xml" -OutputDir "reports\"
```

---

## NIST SP 800-82 Controls Coverage

| Check | NIST SP 800-82 | CIS Control |
|---|---|---|
| Firewall rule review | SC-7, CM-7 | 12.4, 9.2 |
| VPN encryption strength | SC-8, SC-13 | 14.4 |
| DNS hardening | SC-20, SC-22 | 9.6 |
| DHCP security | SC-5, CM-7 | 12.4 |
| Default-deny policy | SC-7(5) | 12.4 |
| Logging enabled on rules | AU-2, AU-12 | 6.2 |

---

## Hardening Procedures

See [`docs/HARDENING_GUIDE.md`](docs/HARDENING_GUIDE.md) for step-by-step hardening procedures covering:
- pfSense firewall rule review and cleanup
- IPsec VPN configuration best practices
- DNS/DHCP security hardening
- Logging and monitoring configuration

---

## Skills Demonstrated

- Network device configuration review and security gap identification
- Firewall configuration parsing and automated misconfiguration detection
- VPN, DNS, and DHCP security hardening
- Compliance documentation aligned with NIST SP 800-82 and CIS Controls
- Python scripting and PowerShell automation for security reporting
