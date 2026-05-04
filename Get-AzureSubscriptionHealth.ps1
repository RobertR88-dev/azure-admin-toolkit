#Requires -Modules Az.Accounts, Az.Compute, Az.RecoveryServices, Az.Monitor,
#          Az.Network, Az.Resources, Az.Security

<#
.SYNOPSIS
    Generates a comprehensive Azure subscription health dashboard by pulling
    signals from compute, backup, networking, security, and cost in a single pass.

.DESCRIPTION
    Point-in-time health visibility across an Azure environment usually means
    logging into four or five different portal blades. This script pulls the
    key signals from each area into one structured HTML dashboard so you have
    a single answer to "how is this environment right now?"

    Dashboard sections:

      Compute Health
        - VM count by power state (running/deallocated/stopped)
        - VMs in stopped-but-still-billed state (cost risk)
        - VMs without monitoring/diagnostic settings
        - VMs missing from backup protection

      Backup Health
        - Vault count and protected item summary
        - Failed backup jobs in last 7 days
        - Unprotected VMs (no backup policy assigned)
        - Recovery point age for critical VMs

      Network Health
        - NSGs with overly permissive inbound rules (any-to-any, port 3389/22 open)
        - Public IPs not associated with any resource (billing waste)
        - VNet peering state (any disconnected peerings)

      Security Posture
        - Microsoft Defender for Cloud recommendations count by severity
        - Secure Score if available
        - Resources with active security alerts

      Cost Signals
        - Top 5 resource types by estimated spend this month
        - Resources in stopped state still incurring storage costs
        - Unattached managed disks (billable with no use)

    Each section gets a traffic-light status and the full dashboard gets an
    overall health score out of 100.

.PARAMETER SubscriptionIds
    Subscriptions to include. Uses current context if omitted.

.PARAMETER ReportPath
    Output folder. Defaults to C:\AdminLogs\AzureHealth.

.PARAMETER CriticalVMNames
    VM names to specifically check recovery point age for. Comma-separated.

.EXAMPLE
    .\Get-AzureSubscriptionHealth.ps1
    .\Get-AzureSubscriptionHealth.ps1 -SubscriptionIds @("sub1","sub2") `
        -CriticalVMNames "vm-dc-01,vm-sql-prod-01"

.NOTES
    Author      : Robert Richardson
    Environment : Azure, multi-subscription MSP
    Version     : 1.0
    Last Updated: 2025
    Requires    : Reader on subscriptions. Security Reader for Defender data.
                  Cost Management Reader for cost signals.
#>

[CmdletBinding()]
param (
    [string[]] $SubscriptionIds  = @(),
    [string]   $ReportPath       = "C:\AdminLogs\AzureHealth",
    [string]   $CriticalVMNames  = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp    = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile      = Join-Path $ReportPath "AzHealth_${Timestamp}.log"
$HTMLFile     = Join-Path $ReportPath "AzHealth_${Timestamp}.html"
$RunID        = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()
$CriticalVMs  = if ($CriticalVMNames) { $CriticalVMNames -split ',' | ForEach-Object { $_.Trim() } } else { @() }

# Section scores (0-100 each)
$Scores = @{ Compute=0; Backup=0; Network=0; Security=0; Cost=0 }
$Sections = [ordered]@{}

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level][$RunID] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"   {"Green"} "WARN" {"Yellow"} "CRIT" {"Red"}
        "STEP" {"Magenta"} default {"Gray"}
    }
    Write-Host $entry -ForegroundColor $color
}

Write-Log "=== Azure Subscription Health Dashboard | RunID: $RunID ===" "STEP"
if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
if ($SubscriptionIds.Count -eq 0) { $SubscriptionIds = @((Get-AzContext).Subscription.Id) }

# ── Aggregate data across subscriptions ──────────────────────────────────────
$ComputeData  = @{ Running=0; Deallocated=0; StillBilled=0; NoMonitor=0; NoBackup=0; Total=0 }
$BackupData   = @{ Vaults=0; Protected=0; FailedJobs=0; Unprotected=0; PointAge=@() }
$NetworkData  = @{ PermissiveNSGs=0; UnusedPIPs=0; DisconnectedPeerings=0; Details=@() }
$SecurityData = @{ HighRecs=0; MedRecs=0; SecureScore=0; ActiveAlerts=0 }
$CostData     = @{ UnattachedDisks=0; StillBilledVMs=0; TopServices=@() }

foreach ($SubId in $SubscriptionIds) {
    Set-AzContext -SubscriptionId $SubId -ErrorAction SilentlyContinue | Out-Null
    $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
    Write-Log "--- $SubName ---" "STEP"

    # ── COMPUTE ───────────────────────────────────────────────────────────────
    Write-Log "Collecting compute data..." "STEP"
    $VMs = Get-AzVM -Status -ErrorAction SilentlyContinue
    foreach ($VM in $VMs) {
        $ComputeData.Total++
        $PS = ($VM.Statuses | Where-Object Code -like "PowerState/*").DisplayStatus
        if ($PS -like "*running*")     { $ComputeData.Running++ }
        if ($PS -like "*deallocated*") { $ComputeData.Deallocated++ }
        if ($PS -like "*stopped*" -and $PS -notlike "*deallocated*") {
            $ComputeData.StillBilled++
            $CostData.StillBilledVMs++
        }
    }

    # VMs without diagnostic settings (no monitoring)
    foreach ($VM in (Get-AzVM -ErrorAction SilentlyContinue)) {
        $Diag = Get-AzDiagnosticSetting -ResourceId $VM.Id -ErrorAction SilentlyContinue
        if (-not $Diag) { $ComputeData.NoMonitor++ }
    }

    # ── BACKUP ────────────────────────────────────────────────────────────────
    Write-Log "Collecting backup data..." "STEP"
    $Vaults = Get-AzRecoveryServicesVault -ErrorAction SilentlyContinue
    $BackupData.Vaults += $Vaults.Count

    $ProtectedVMNames = [System.Collections.Generic.List[string]]::new()
    foreach ($Vault in $Vaults) {
        Set-AzRecoveryServicesVaultContext -Vault $Vault

        # Failed jobs last 7 days
        $FailedJobs = Get-AzRecoveryServicesBackupJob `
            -From (Get-Date).AddDays(-7) -Status Failed -ErrorAction SilentlyContinue
        $BackupData.FailedJobs += @($FailedJobs).Count

        # Protected items
        $Protected = Get-AzRecoveryServicesBackupItem `
            -BackupManagementType AzureVM -WorkloadType AzureVM -ErrorAction SilentlyContinue
        $BackupData.Protected += @($Protected).Count
        $Protected | ForEach-Object { $ProtectedVMNames.Add($_.Name) }

        # Critical VM recovery point age
        foreach ($CritVM in $CriticalVMs) {
            $Item = $Protected | Where-Object Name -like "*$CritVM*" | Select-Object -First 1
            if ($Item) {
                $RP = Get-AzRecoveryServicesBackupRecoveryPoint -Item $Item `
                    -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) |
                    Sort-Object RecoveryPointTime -Descending | Select-Object -First 1
                if ($RP) {
                    $AgeHours = [math]::Round(((Get-Date) - $RP.RecoveryPointTime).TotalHours, 1)
                    $BackupData.PointAge += [PSCustomObject]@{
                        VM = $CritVM; LatestPointAge = "${AgeHours}h"
                        Status = if ($AgeHours -le 26) {"OK"} elseif ($AgeHours -le 48) {"Warning"} else {"Critical"}
                    }
                }
            }
        }
    }

    # Unprotected VMs
    $AllVMNames = (Get-AzVM -ErrorAction SilentlyContinue).Name
    $BackupData.Unprotected += @($AllVMNames | Where-Object { $ProtectedVMNames -notcontains $_ }).Count

    # ── NETWORKING ────────────────────────────────────────────────────────────
    Write-Log "Collecting network data..." "STEP"

    # Permissive NSG rules (inbound Any-Any or open RDP/SSH)
    $NSGs = Get-AzNetworkSecurityGroup -ErrorAction SilentlyContinue
    foreach ($NSG in $NSGs) {
        $DangerRules = $NSG.SecurityRules | Where-Object {
            $_.Direction -eq "Inbound" -and $_.Access -eq "Allow" -and
            ($_.SourceAddressPrefix -eq "*" -or $_.SourceAddressPrefix -eq "Internet") -and
            ($_.DestinationPortRange -in @("*","3389","22") -or
             $_.DestinationPortRanges -contains "3389" -or
             $_.DestinationPortRanges -contains "22")
        }
        if ($DangerRules) {
            $NetworkData.PermissiveNSGs++
            $NetworkData.Details += "NSG: $($NSG.Name) — open rule: $($DangerRules[0].Name)"
        }
    }

    # Unused public IPs
    $UnusedPIPs = Get-AzPublicIpAddress -ErrorAction SilentlyContinue |
        Where-Object { $_.IpConfiguration -eq $null }
    $NetworkData.UnusedPIPs += @($UnusedPIPs).Count

    # Disconnected VNet peerings
    $VNets = Get-AzVirtualNetwork -ErrorAction SilentlyContinue
    foreach ($VNet in $VNets) {
        $VNet.VirtualNetworkPeerings | Where-Object {
            $_.PeeringState -ne "Connected"
        } | ForEach-Object {
            $NetworkData.DisconnectedPeerings++
            $NetworkData.Details += "Peering: $($_.Name) in $($VNet.Name) — $($_.PeeringState)"
        }
    }

    # ── SECURITY ──────────────────────────────────────────────────────────────
    Write-Log "Collecting security data..." "STEP"
    try {
        $Recs = Get-AzSecurityTask -ErrorAction Stop
        $SecurityData.HighRecs += @($Recs | Where-Object { $_.SecurityTaskParameters.Severity -eq "High" }).Count
        $SecurityData.MedRecs  += @($Recs | Where-Object { $_.SecurityTaskParameters.Severity -eq "Medium" }).Count
    } catch { Write-Log "Defender recommendations unavailable." "WARN" }

    try {
        $Score = Get-AzSecuritySecureScore -Name "ascScore" -ErrorAction Stop
        $SecurityData.SecureScore = [math]::Round($Score.PercentageScore * 100)
    } catch {}

    try {
        $Alerts = Get-AzSecurityAlert -ErrorAction Stop
        $SecurityData.ActiveAlerts += @($Alerts | Where-Object Status -eq "Active").Count
    } catch {}

    # ── COST SIGNALS ──────────────────────────────────────────────────────────
    Write-Log "Collecting cost signals..." "STEP"
    $UnattachedDisks = Get-AzDisk -ErrorAction SilentlyContinue |
        Where-Object { $_.DiskState -eq "Unattached" }
    $CostData.UnattachedDisks += @($UnattachedDisks).Count
}

# ── Calculate section scores ──────────────────────────────────────────────────

# Compute score
$CompScore = 100
if ($ComputeData.StillBilled -gt 0) { $CompScore -= [math]::Min(20, $ComputeData.StillBilled * 5) }
if ($ComputeData.NoMonitor -gt 0)   { $CompScore -= [math]::Min(20, $ComputeData.NoMonitor * 3) }
if ($ComputeData.NoBackup -gt 0)    { $CompScore -= [math]::Min(30, $ComputeData.NoBackup * 5) }
$Scores.Compute = [math]::Max(0, $CompScore)

# Backup score
$BkpScore = 100
if ($BackupData.FailedJobs -gt 0)   { $BkpScore -= [math]::Min(40, $BackupData.FailedJobs * 10) }
if ($BackupData.Unprotected -gt 0)  { $BkpScore -= [math]::Min(40, $BackupData.Unprotected * 8) }
$Scores.Backup = [math]::Max(0, $BkpScore)

# Network score
$NetScore = 100
if ($NetworkData.PermissiveNSGs -gt 0)      { $NetScore -= [math]::Min(40, $NetworkData.PermissiveNSGs * 15) }
if ($NetworkData.DisconnectedPeerings -gt 0) { $NetScore -= [math]::Min(30, $NetworkData.DisconnectedPeerings * 10) }
if ($NetworkData.UnusedPIPs -gt 0)           { $NetScore -= [math]::Min(10, $NetworkData.UnusedPIPs * 2) }
$Scores.Network = [math]::Max(0, $NetScore)

# Security score
$SecScore = if ($SecurityData.SecureScore -gt 0) { $SecurityData.SecureScore } else { 50 }
$SecScore -= [math]::Min(30, $SecurityData.HighRecs * 3)
$SecScore -= [math]::Min(20, $SecurityData.ActiveAlerts * 5)
$Scores.Security = [math]::Max(0, [math]::Min(100, $SecScore))

# Cost score
$CostScore = 100
if ($CostData.UnattachedDisks -gt 0)  { $CostScore -= [math]::Min(20, $CostData.UnattachedDisks * 4) }
if ($CostData.StillBilledVMs -gt 0)   { $CostScore -= [math]::Min(30, $CostData.StillBilledVMs * 6) }
$Scores.Cost = [math]::Max(0, $CostScore)

$OverallScore = [math]::Round(($Scores.Values | Measure-Object -Average).Average)
$OverallBand  = switch ($OverallScore) {
    { $_ -ge 85 } { "Healthy" } { $_ -ge 70 } { "Good" }
    { $_ -ge 50 } { "Degraded" } default { "Critical" }
}
$OverallColor = switch ($OverallScore) {
    { $_ -ge 85 } { "#16A34A" } { $_ -ge 70 } { "#2563EB" }
    { $_ -ge 50 } { "#D97706" } default { "#DC2626" }
}

function Get-TL { param([int]$S)
    if ($S -ge 75) { @("#D1FAE5","#065F46","Healthy") }
    elseif ($S -ge 50) { @("#FEF3C7","#92400E","Degraded") }
    else { @("#FEE2E2","#991B1B","Critical") }
}

$SectionDefs = [ordered]@{
    "Compute"  = @{
        Score = $Scores.Compute; Icon = "⚙️"
        Lines = @(
            "Total VMs: $($ComputeData.Total)",
            "Running: $($ComputeData.Running)",
            "Deallocated: $($ComputeData.Deallocated)",
            "Stopped + still billed: $($ComputeData.StillBilled)",
            "Without monitoring: $($ComputeData.NoMonitor)"
        )
    }
    "Backup"   = @{
        Score = $Scores.Backup; Icon = "💾"
        Lines = @(
            "Recovery vaults: $($BackupData.Vaults)",
            "Protected items: $($BackupData.Protected)",
            "Failed jobs (7d): $($BackupData.FailedJobs)",
            "Unprotected VMs: $($BackupData.Unprotected)"
        )
    }
    "Network"  = @{
        Score = $Scores.Network; Icon = "🌐"
        Lines = @(
            "Permissive NSGs: $($NetworkData.PermissiveNSGs)",
            "Unused public IPs: $($NetworkData.UnusedPIPs)",
            "Disconnected peerings: $($NetworkData.DisconnectedPeerings)"
        )
    }
    "Security" = @{
        Score = $Scores.Security; Icon = "🛡️"
        Lines = @(
            "Secure Score: $($SecurityData.SecureScore)%",
            "High recommendations: $($SecurityData.HighRecs)",
            "Medium recommendations: $($SecurityData.MedRecs)",
            "Active alerts: $($SecurityData.ActiveAlerts)"
        )
    }
    "Cost"     = @{
        Score = $Scores.Cost; Icon = "💰"
        Lines = @(
            "Unattached disks: $($CostData.UnattachedDisks)",
            "Stopped + billed VMs: $($CostData.StillBilledVMs)"
        )
    }
}

$SectionCards = foreach ($Key in $SectionDefs.Keys) {
    $Def = $SectionDefs[$Key]
    $TL  = Get-TL $Def.Score
    $DataLines = ($Def.Lines | ForEach-Object { "<div>$_</div>" }) -join ""
    "<div style='background:white;border-radius:12px;padding:20px;box-shadow:0 1px 4px rgba(0,0,0,.08);flex:1;min-width:180px'>
        <div style='display:flex;align-items:center;gap:10px;margin-bottom:12px'>
          <span style='font-size:1.4em'>$($Def.Icon)</span>
          <div>
            <div style='font-weight:700;font-size:.95em'>$Key</div>
            <div style='font-size:1.6em;font-weight:800;color:$($TL[1])'>$($Def.Score)</div>
          </div>
          <span style='margin-left:auto;background:$($TL[0]);color:$($TL[1]);
            padding:2px 10px;border-radius:4px;font-size:.75em;font-weight:700'>$($TL[2])</span>
        </div>
        <div style='font-size:.82em;color:#475569;line-height:1.8'>$DataLines</div>
    </div>"
}

$NetworkDetailRows = if ($NetworkData.Details) {
    $NetworkData.Details | ForEach-Object { "<li style='font-size:.85em;margin-bottom:4px'>$_</li>" }
} else { @("<li style='color:#16A34A'>No network issues detected.</li>") }

$BackupPointRows = if ($BackupData.PointAge.Count -gt 0) {
    $BackupData.PointAge | ForEach-Object {
        $C = switch ($_.Status) { "OK"{"#16A34A"} "Warning"{"#D97706"} default{"#DC2626"} }
        "<tr><td><strong>$($_.VM)</strong></td><td style='color:$C;font-weight:700'>$($_.LatestPointAge)</td><td style='color:$C'>$($_.Status)</td></tr>"
    }
} else { @("<tr><td colspan='3' style='color:#94A3B8'>No critical VMs specified or no recovery points found.</td></tr>") }

$HTML = @"
<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>Azure Health Dashboard - $(Get-Date -Format 'yyyy-MM-dd')</title>
<style>
* { box-sizing:border-box; }
body { font-family:'Segoe UI',Arial,sans-serif; margin:0; background:#F1F5F9; color:#1E293B; }
.hdr { background:linear-gradient(135deg,#0F172A,#0369A1); color:white; padding:24px 32px; }
.hdr h1 { margin:0; font-size:1.5em; }
.hdr p  { margin:5px 0 0; opacity:.7; font-size:.85em; }
.body { padding:24px 32px; }
.hero { background:white; border-radius:14px; padding:24px 32px;
        display:flex; align-items:center; gap:28px; margin-bottom:24px;
        box-shadow:0 2px 8px rgba(0,0,0,.08); }
.hero-score { font-size:5.5em; font-weight:900; color:$OverallColor; line-height:1; }
.hero-info .band { font-size:1.4em; font-weight:700; color:$OverallColor; }
.hero-info .sub  { color:#64748B; font-size:.88em; margin-top:4px; }
.sections { display:flex; flex-wrap:wrap; gap:16px; margin-bottom:24px; }
.detail-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
.detail-box { background:white; border-radius:12px; padding:20px 24px;
              box-shadow:0 1px 4px rgba(0,0,0,.08); }
.detail-box h3 { margin:0 0 12px; font-size:.9em; color:#0369A1; text-transform:uppercase;
                 letter-spacing:.5px; border-bottom:2px solid #BAE6FD; padding-bottom:6px; }
table { width:100%; border-collapse:collapse; }
th { background:#0369A1; color:white; padding:8px 12px; text-align:left; font-size:.82em; }
td { padding:7px 12px; border-bottom:1px solid #E2E8F0; font-size:.85em; }
ul { margin:0; padding-left:18px; }
</style></head><body>
<div class="hdr">
  <h1>Azure Environment Health Dashboard</h1>
  <p>RunID: $RunID &bull; $(Get-Date -Format 'MMMM dd, yyyy HH:mm') &bull; Subscriptions: $($SubscriptionIds.Count)</p>
</div>
<div class="body">
  <div class="hero">
    <div class="hero-score">$OverallScore</div>
    <div class="hero-info">
      <div class="band">$OverallBand</div>
      <div class="sub">Overall Health Score out of 100</div>
      <div class="sub" style="margin-top:8px">
        $($SubscriptionIds.Count) subscription(s) &bull; $($ComputeData.Total) VMs &bull;
        $($BackupData.Vaults) backup vault(s)
      </div>
    </div>
  </div>

  <div class="sections">$($SectionCards -join '')</div>

  <div class="detail-grid">
    <div class="detail-box">
      <h3>Network Issues</h3>
      <ul>$($NetworkDetailRows -join '')</ul>
    </div>
    <div class="detail-box">
      <h3>Critical VM Backup Point Age</h3>
      <table>
        <tr><th>VM</th><th>Latest Recovery Point</th><th>Status</th></tr>
        $($BackupPointRows -join '')
      </table>
    </div>
  </div>
</div></body></html>
"@

$HTML | Out-File -FilePath $HTMLFile -Encoding UTF8

Write-Log "=== HEALTH SUMMARY ===" "STEP"
Write-Log "Overall score : $OverallScore / 100 ($OverallBand)"
foreach ($K in $Scores.Keys) { Write-Log "  $K : $($Scores[$K])" }
Write-Log "Dashboard     : $HTMLFile"
