# Enterprise Lab Risk Register (NIST CSF 2.0 & CIS Controls v8)

| Risk ID | Risk Description | Framework Mapping | Likelihood (1-5) | Impact (1-5) | Inherent Risk | Remediation Plan | Owner | Status |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| **RISK-001** | Legacy AD service accounts use weak passwords and RC4 encryption, enabling offline Kerberoasting and privilege escalation. | **NIST CSF 2.0:** PR.AA-01<br>**CIS v8:** Control 5.2 | 4 (High) | 5 (High) | **Critical (20)** | Enforce 25-char passwords via GPO; migrate to gMSA; deploy SIEM alert for Event ID 4769 (`0x17`). | IAM / SecOps | In Progress |
| **RISK-002** | Windows endpoints lack centralized PowerShell Script Block Logging, creating blind spots during incident response. | **NIST CSF 2.0:** DE.CM-09<br>**CIS v8:** Control 8.5 | 3 (Med) | 4 (High) | **High (12)** | Enable PowerShell Script Block Logging (`Event ID 4104`) via GPO and verify compliance with `Audit-WindowsHardening.ps1`. | Endpoint Engineering | Open |
| **RISK-003** | Legacy SMBv1 protocol presence increases exposure to wormable lateral-movement exploits. | **NIST CSF 2.0:** PR.PS-01<br>**CIS v8:** Control 4.8 | 2 (Low) | 5 (High) | **Medium (10)** | Audit all Windows endpoints for SMBv1 and disable via GPO/PowerShell baseline. | Systems Admin | Mitigated |
