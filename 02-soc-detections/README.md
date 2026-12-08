# SOC Detection & Triage Playbook: Kerberoasting (`Event ID 4769`)

## Detection Rule
See [`kerberoast-alert.yml`](kerberoast-alert.yml) for the Sigma rule targeting RC4 (`0x17`) TGS ticket requests excluding machine accounts (`$`) and `krbtgt`.

## Tier 1 / Tier 2 Triage Steps
1. **Validate the Source Endpoint:** Confirm whether the requesting host is an authorized IT/DBA workstation or a standard user endpoint.
2. **Check Request Volume & Timing:** One TGS request can be legitimate legacy app traffic; 5+ requests across different SPNs within 60 seconds strongly indicates automated enumeration (e.g., Rubeus or Impacket `GetUserSPNs.py`).
3. **Correlate Process Creation:** Pivot to Sysmon `Event ID 1` or PowerShell `Event ID 4104` on the source host around the same timestamp for suspicious scripts or tools.
4. **Containment & Recovery:** If confirmed malicious, isolate the host via EDR, revoke Kerberos tickets, and force password resets on both the compromised user and targeted service accounts.
