<#
.SYNOPSIS
    Read-only Windows Endpoint Security Baseline Audit Script.
.DESCRIPTION
    Checks key CIS / NIST-aligned Windows security controls without making
    destructive changes: PowerShell Script Block Logging, Windows Firewall
    profiles, and SMBv1 status. Exports a clean pass/fail summary.
#>

[CmdletBinding()]
param(
    [string]$ExportCsvPath
)

$results = New-Object System.Collections.Generic.List[PSObject]

# 1. Check PowerShell Script Block Logging (Event ID 4104)
$sbPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
$sbVal = (Get-ItemProperty -Path $sbPath -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue).EnableScriptBlockLogging
$results.Add([PSCustomObject]@{
    Control   = "PowerShell Script Block Logging (Event ID 4104)"
    Framework = "CIS v8 8.5 / NIST DE.CM-09"
    Status    = if ($sbVal -eq 1) { "PASS" } else { "FAIL" }
    Details   = if ($sbVal -eq 1) { "Enabled via Policy" } else { "Not enabled in HKLM policy" }
})

# 2. Check Windows Firewall Profiles
$fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
if ($fwProfiles) {
    $disabled = ($fwProfiles | Where-Object { -not $_.Enabled }).Name
    $results.Add([PSCustomObject]@{
        Control   = "Windows Defender Firewall (All Profiles)"
        Framework = "CIS v8 4.5 / NIST PR.IR-01"
        Status    = if (-not $disabled) { "PASS" } else { "FAIL" }
        Details   = if (-not $disabled) { "Domain, Private, and Public enabled" } else { "Disabled: $($disabled -join ', ')" }
    })
}

# 3. Check SMBv1 Protocol Status
$smb1 = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name SMB1 -ErrorAction SilentlyContinue).SMB1
$results.Add([PSCustomObject]@{
    Control   = "SMBv1 Server Disabled"
    Framework = "CIS v8 4.8 / NIST PR.PS-01"
    Status    = if ($smb1 -eq 0 -or $null -eq $smb1) { "PASS" } else { "FAIL" }
    Details   = if ($smb1 -eq 0) { "Explicitly disabled (SMB1=0)" } elseif ($null -eq $smb1) { "Default disabled on modern Windows" } else { "Enabled (SMB1=$smb1)" }
})

$results | Format-Table -AutoSize

if ($ExportCsvPath) {
    $results | Export-Csv -Path $ExportCsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "`n[SAVED] Audit report exported to $ExportCsvPath" -ForegroundColor Green
}
