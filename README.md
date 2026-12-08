# Attack, Detect, and Govern â€” Enterprise Home Lab

An end-to-end cybersecurity portfolio lab demonstrating how **Offensive Security (Pentesting)**, **Defensive Operations (SOC / Detection Engineering)**, **GRC (Governance, Risk & Compliance)**, and **Endpoint Engineering (PowerShell Automation)** work together to identify, detect, and remediate enterprise Active Directory risk.

## Lab Architecture
- **Target Domain (`corp.local`):** Windows Server Active Directory Domain Controller + Windows 10/11 Workstation.
- **Attacker Node:** Kali Linux on an isolated host-only virtual network.
- **Detection Stack:** Sysmon + Windows Event Forwarding into Wazuh / Splunk SIEM.

## Portfolio Deliverables
| Phase | Folder | What's Inside |
| :--- | :--- | :--- |
| **1. Attack** | [`01-pentest-report/`](01-pentest-report/) | Formal vulnerability report with CVSS 3.1 scoring, MITRE ATT&CK mapping, and remediation steps. |
| **2. Detect** | [`02-soc-detections/`](02-soc-detections/) | Sigma detection rule for Kerberoasting (`Event ID 4769`) + Tier 1/2 SOC triage playbook. |
| **3. Govern** | [`03-grc-compliance/`](03-grc-compliance/) | Business-aligned Risk Register mapped to **NIST CSF 2.0** and **CIS Controls v8**. |
| **4. Remediate** | [`04-remediation-scripts/`](04-remediation-scripts/) | PowerShell auditing script (`Audit-WindowsHardening.ps1`) verifying logging and baseline controls. |
