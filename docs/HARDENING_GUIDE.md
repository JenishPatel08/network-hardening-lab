# Network Device Hardening Guide

Aligned with **NIST SP 800-82 Rev 3** and **CIS Controls v8**

---

## 1. Firewall Rule Hardening (pfSense)

### 1.1 Implement Default-Deny Policy
- Ensure the **last rule** in every interface ruleset is an explicit **block any → any**
- Never rely on implicit deny — log it explicitly for audit trails
- **Control:** NIST SP 800-82: SC-7(5) | CIS Control 12.4

### 1.2 Remove / Disable Unused Rules
- Run the audit script monthly: `python scripts/parse_fw_rules.py`
- Rules with zero hits for 90+ days should be reviewed and removed
- Document all rule changes in a change log (CM-3)
- **Control:** NIST SP 800-82: CM-7, CM-6 | CIS Control 12.8

### 1.3 Restrict Management Access
- Never allow SSH, Telnet, RDP, or HTTP management ports from WAN
- Restrict management interfaces to dedicated admin VLAN only
- Use SSH key-based auth; disable password-only login
- **Control:** NIST SP 800-82: AC-17, SC-7 | CIS Control 4.3, 11.3

### 1.4 Enable Logging on All ALLOW Rules
- Every ALLOW rule must have the `log` flag enabled
- Forward logs to SIEM (Splunk/Wazuh) for correlation
- **Control:** NIST SP 800-82: AU-2, AU-12 | CIS Control 6.2

---

## 2. VPN (IPsec) Hardening

### 2.1 Use IKEv2 Only
- Disable IKEv1 — vulnerable to downgrade attacks
- **Phase 1 settings:** IKEv2, AES-256-GCM, SHA-256, DH Group 14+
- **Phase 2 settings:** AES-256-GCM, SHA-256, PFS enabled (DH Group 14+)
- **Control:** NIST SP 800-82: SC-8, SC-13 | CIS Control 14.4

### 2.2 Enforce Perfect Forward Secrecy (PFS)
- Enable PFS on all Phase 2 proposals
- Prevents decryption of past sessions if long-term key is compromised
- **Control:** NIST SP 800-82: SC-13 | CIS Control 14.4

---

## 3. DNS Hardening

### 3.1 Enable DNS over TLS (DoT)
- Configure pfSense DNS Resolver to use DoT upstream resolvers
- Prevents DNS query interception and snooping
- **Control:** NIST SP 800-82: SC-20, SC-22 | CIS Control 9.6

### 3.2 Disable Open Recursive Resolver
- DNS resolver should only answer queries from internal networks
- Block DNS queries from WAN on UDP/TCP 53
- **Control:** NIST SP 800-82: CM-7 | CIS Control 9.6

---

## 4. DHCP Hardening

### 4.1 Use Static DHCP Bindings for Critical Devices
- Servers, firewalls, and network infrastructure should have static IP bindings
- Prevents IP reassignment and simplifies firewall rule management
- **Control:** NIST SP 800-82: SC-5, CM-7

### 4.2 Enable DHCP Snooping (on managed switches)
- Prevents rogue DHCP servers on the network
- Allow DHCP replies only from the trusted DHCP server port
- **Control:** NIST SP 800-82: SC-5 | CIS Control 12.4

---

## 5. Logging & Monitoring

- Forward all firewall, VPN, DNS logs to centralized SIEM
- Retain logs for minimum 90 days (1 year recommended for compliance)
- Set up alerts for: failed auth attempts, rule changes, config modifications
- **Control:** NIST SP 800-82: AU-2, AU-6, AU-12 | CIS Control 6.2, 6.3

---

## Change Log Template

| Date | Changed By | Rule/Setting | Change Made | Ticket/Justification |
|---|---|---|---|---|
| YYYY-MM-DD | Name | Rule #X | Added/Modified/Removed | INC-XXXX |
