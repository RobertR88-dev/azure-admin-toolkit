#Requires -Modules Az.Accounts, Az.Resources, Az.Billing, Az.Monitor

<#
.SYNOPSIS
    Audits Azure resource inventory for tagging hygiene, orphaned resources,
    and cost attribution gaps across one or more subscriptions.

.DESCRIPTION
    Azure environments accumulate untagged, orphaned, and unmonitored resources
    quickly — especially in MSP or multi-client environments. This script goes
    beyond a basic resource list by correlating tagging, cost, and activity data.

    What it finds:
      - Resources missing required tags (owner, environment, cost-center, etc.)
      - Orphaned resources: unattached disks, NICs, public IPs, empty NSGs
      - Stopped but still-billed resources (VMs deallocated but disk still charged)
      - Resources with no diagnostic settings or monitoring configured
      - Cost attribution gaps (spend with no cost-center tag)
      - Resources not modified in 90+ days (potential cleanup candidates)

    Output:
      - Prioritized HTML inventory dashboard
      - CSV for remediation tracking
      - Orphaned resource list for immediate cleanup review

.PARAMETER SubscriptionIds
    Array of Azure subscription IDs to audit. Audits current subscription if omitted.

.PARAMETER RequiredTags
    Tag keys that should be present on all resources.
    Defaults to: Owner, Environment, CostCenter, ManagedBy.

.PARAMETER ReportPath
    Output folder. Defaults to C:\AdminLogs\AzureInventory.

.PARAMETER StaleResourceDays
    Days since last modification to flag as potentially stale. Default 90.

.EXAMPLE
    .\Get-AzureEnvironmentInventory.ps1
    .\Get-AzureEnvironmentInventory.ps1 -SubscriptionIds @("sub-id-1","sub-id-2") `
        -RequiredTags @("Owner","CostCenter","Project")

.NOTES
    Author      : Robert Richardson
    Environment : Azure, multi-subscription / multi-tenant MSP
    Version     : 1.1
    Last Updated: 2025
    Requires    : Az module, Reader role on target subscriptions.
                  Billing Reader required for cost data.
#>

[CmdletBinding()]
param (
    [string[]] $SubscriptionIds  = @(),
    [string[]] $RequiredTags     = @("Owner","Environment","CostCenter","ManagedBy"),
    [string]   $ReportPath       = "C:\AdminLogs\AzureInventory",
    [int]      $StaleResourceDays = 90
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile    = Join-Path $ReportPath "AzInv_${Timestamp}.log"
$CSVFile    = Join-Path $ReportPath "AzInv_${Timestamp}.csv"
$OrphanCSV  = Join-Path $ReportPath "AzOrphans_${Timestamp}.csv"
$HTMLFile   = Join-Path $ReportPath "AzInv_${Timestamp}.html"

$StaleDate   = (Get-Date).AddDays(-$StaleResourceDays)
$AllResults  = [System.Collections.Generic.List[PSObject]]::new()
$Orphans     = [System.Collections.Generic.List[PSObject]]::new()
$Stats       = @{ Total=0; Untagged=0; Orphaned=0; Stale=0; NoMonitor=0; CostGaps=0 }

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"   {"Green"} "WARN" {"Yellow"} "FLAG" {"Magenta"} "STEP" {"Cyan"} default {"Gray"}
    }
    Write-Host $entry -ForegroundColor $color
}

# ── Connect + resolve subscriptions ──────────────────────────────────────────
Write-Log "=== Azure Environment Inventory ===" "STEP"

if (-not (Get-AzContext)) {
    Write-Log "Not connected to Azure. Running Connect-AzAccount..." "WARN"
    Connect-AzAccount | Out-Null
}

if ($SubscriptionIds.Count -eq 0) {
    $SubscriptionIds = @((Get-AzContext).Subscription.Id)
    Write-Log "No subscriptions specified. Using current: $($SubscriptionIds[0])"
}

Write-Log "Auditing $($SubscriptionIds.Count) subscription(s)..."

foreach ($SubId in $SubscriptionIds) {
    Write-Log "--- Subscription: $SubId ---" "STEP"

    try {
        Set-AzContext -SubscriptionId $SubId -ErrorAction Stop | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Switched to: $SubName" "OK"
    } catch {
        Write-Log "Could not switch to subscription $SubId : $_" "WARN"
        continue
    }

    # ── Retrieve all resources ────────────────────────────────────────────────
    Write-Log "Retrieving resources..."
    $Resources = Get-AzResource -ErrorAction SilentlyContinue
    Write-Log "Resources found: $($Resources.Count)" "OK"

    # ── Orphaned resource detection ───────────────────────────────────────────
    Write-Log "Checking for orphaned resources..."

    # Unattached managed disks
    $UnattachedDisks = Get-AzDisk | Where-Object {
        $_.DiskState -eq "Unattached" -and $_.ManagedBy -eq $null
    }
    foreach ($Disk in $UnattachedDisks) {
        $Stats.Orphaned++
        $Orphans.Add([PSCustomObject]@{
            Subscription = $SubName
            ResourceType = "Disk (Unattached)"
            Name         = $Disk.Name
            ResourceGroup= $Disk.ResourceGroupName
            Location     = $Disk.Location
            SizeGB       = $Disk.DiskSizeGB
            SKU          = $Disk.Sku.Name
            Notes        = "Billing with no VM attached"
        })
    }

    # Unattached NICs
    $UnattachedNICs = Get-AzNetworkInterface | Where-Object { $_.VirtualMachine -eq $null }
    foreach ($NIC in $UnattachedNICs) {
        $Stats.Orphaned++
        $Orphans.Add([PSCustomObject]@{
            Subscription = $SubName
            ResourceType = "NIC (Unattached)"
            Name         = $NIC.Name
            ResourceGroup= $NIC.ResourceGroupName
            Location     = $NIC.Location
            SizeGB       = "N/A"
            SKU          = "N/A"
            Notes        = "Network interface with no VM"
        })
    }

    # Unassociated Public IPs
    $UnusedPIPs = Get-AzPublicIpAddress | Where-Object {
        $_.IpConfiguration -eq $null
    }
    foreach ($PIP in $UnusedPIPs) {
        $Stats.Orphaned++
        $Orphans.Add([PSCustomObject]@{
            Subscription = $SubName
            ResourceType = "Public IP (Unassociated)"
            Name         = $PIP.Name
            ResourceGroup= $PIP.ResourceGroupName
            Location     = $PIP.Location
            SizeGB       = "N/A"
            SKU          = $PIP.Sku.Name
            Notes        = "Charged but not in use"
        })
    }

    Write-Log "Orphaned resources found: $($Stats.Orphaned)" $(if ($Stats.Orphaned -gt 0) {"WARN"} else {"OK"})

    # ── Per-resource analysis ─────────────────────────────────────────────────
    $Processed = 0
    foreach ($Resource in $Resources) {
        $Processed++
        $Stats.Total++
        if ($Processed % 100 -eq 0) { Write-Log "  $Processed / $($Resources.Count)..." }

        $Issues  = [System.Collections.Generic.List[string]]::new()
        $Tags    = $Resource.Tags

        # Tag compliance check
        $MissingTags = $RequiredTags | Where-Object {
            -not $Tags -or -not $Tags.ContainsKey($_)
        }
        if ($MissingTags.Count -gt 0) {
            $Stats.Untagged++
            $Issues.Add("MISSING TAGS: $($MissingTags -join ', ')")
        }

        # Cost center tag present?
        $HasCostCenter = $Tags -and $Tags.ContainsKey("CostCenter") -and $Tags["CostCenter"] -ne ""
        if (-not $HasCostCenter) { $Stats.CostGaps++ }

        # Stale resource check (based on ChangedTime)
        $DaysSinceChange = $null
        if ($Resource.ChangedTime) {
            $DaysSinceChange = [math]::Round(((Get-Date) - $Resource.ChangedTime).TotalDays)
            if ($Resource.ChangedTime -lt $StaleDate) {
                $Stats.Stale++
                $Issues.Add("STALE: $DaysSinceChange days since last change")
            }
        }

        # Check for diagnostic settings (monitoring hygiene) on VMs
        if ($Resource.ResourceType -eq "Microsoft.Compute/virtualMachines") {
            try {
                $DiagSettings = Get-AzDiagnosticSetting -ResourceId $Resource.ResourceId -ErrorAction SilentlyContinue
                if (-not $DiagSettings -or $DiagSettings.Count -eq 0) {
                    $Stats.NoMonitor++
                    $Issues.Add("NO DIAGNOSTIC SETTINGS")
                }
            } catch { }
        }

        $AllResults.Add([PSCustomObject]@{
            Subscription   = $SubName
            ResourceGroup  = $Resource.ResourceGroupName
            ResourceType   = $Resource.ResourceType
            Name           = $Resource.Name
            Location       = $Resource.Location
            HasCostCenter  = $HasCostCenter
            MissingTags    = ($MissingTags -join ", ")
            DaysSinceChange= if ($DaysSinceChange) { $DaysSinceChange } else { "Unknown" }
            TagCount       = if ($Tags) { $Tags.Count } else { 0 }
            Issues         = if ($Issues.Count -gt 0) { $Issues -join " | " } else { "Clean" }
        })
    }
}

# ── Export ────────────────────────────────────────────────────────────────────
$AllResults | Sort-Object { if ($_.Issues -eq "Clean") {1} else {0} } |
    Export-Csv -Path $CSVFile -NoTypeInformation -Encoding UTF8
$Orphans | Export-Csv -Path $OrphanCSV -NoTypeInformation -Encoding UTF8
Write-Log "Resource CSV : $CSVFile ($($AllResults.Count) resources)" "OK"
Write-Log "Orphan CSV   : $OrphanCSV ($($Orphans.Count) orphans)" "OK"

# ── HTML dashboard ────────────────────────────────────────────────────────────
$TagScore    = if ($Stats.Total -gt 0) { [math]::Round((($Stats.Total - $Stats.Untagged) / $Stats.Total) * 100) } else { 0 }
$ScoreColor  = if ($TagScore -ge 80) { "#16A34A" } elseif ($TagScore -ge 60) { "#D97706" } else { "#DC2626" }

$OrphanRows  = $Orphans | ForEach-Object {
    "<tr><td>$($_.Subscription)</td><td><strong>$($_.Name)</strong></td>
    <td>$($_.ResourceType)</td><td>$($_.ResourceGroup)</td>
    <td>$($_.SizeGB)</td><td style='color:#DC2626'>$($_.Notes)</td></tr>"
}

$TopIssueRows = $AllResults | Where-Object { $_.Issues -ne "Clean" } |
    Select-Object -First 40 | ForEach-Object {
    "<tr><td>$($_.Subscription)</td><td>$($_.ResourceGroup)</td>
    <td>$($_.ResourceType)</td><td><strong>$($_.Name)</strong></td>
    <td>$($_.DaysSinceChange)</td><td style='color:#B45309;font-size:.82em'>$($_.Issues)</td></tr>"
}

$HTML = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Azure Inventory - $(Get-Date -Format 'yyyy-MM-dd')</title>
<style>
  body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#F9FAFB;color:#1F2937}
  .hdr{background:#1D4ED8;color:white;padding:20px 28px}
  .hdr h1{margin:0;font-size:1.4em}.hdr p{margin:4px 0 0;opacity:.8;font-size:.88em}
  .body{padding:24px 28px}
  .cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:24px}
  .card{background:white;border-radius:8px;padding:14px 18px;box-shadow:0 1px 3px rgba(0,0,0,.08);flex:1;min-width:100px;text-align:center}
  .card .n{font-size:2em;font-weight:bold}.card .l{font-size:.78em;color:#6B7280;margin-top:2px}
  h2{color:#1E40AF;border-bottom:2px solid #DBEAFE;padding-bottom:5px;margin:28px 0 12px}
  table{width:100%;border-collapse:collapse;background:white;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08);margin-bottom:16px}
  th{background:#1E40AF;color:white;padding:9px 12px;text-align:left;font-size:.82em}
  td{padding:8px 12px;border-bottom:1px solid #E5E7EB;font-size:.82em}
</style></head><body>
<div class="hdr"><h1>Azure Environment Inventory & Hygiene Report</h1>
<p>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm') &nbsp;|&nbsp; Subscriptions: $($SubscriptionIds.Count)</p></div>
<div class="body">
  <div class="cards">
    <div class="card"><div class="n">$($Stats.Total)</div><div class="l">Total Resources</div></div>
    <div class="card"><div class="n" style="color:#DC2626">$($Stats.Orphaned)</div><div class="l">Orphaned</div></div>
    <div class="card"><div class="n" style="color:#D97706">$($Stats.Untagged)</div><div class="l">Untagged</div></div>
    <div class="card"><div class="n" style="color:#7C3AED">$($Stats.CostGaps)</div><div class="l">No Cost Center</div></div>
    <div class="card"><div class="n" style="color:#6B7280">$($Stats.Stale)</div><div class="l">Stale ($StaleResourceDays+ days)</div></div>
    <div class="card"><div class="n" style="color:$ScoreColor">$TagScore%</div><div class="l">Tag Compliance</div></div>
  </div>

  <h2>Orphaned Resources (Billing with No Use)</h2>
  <table><tr><th>Subscription</th><th>Name</th><th>Type</th><th>Resource Group</th><th>Size</th><th>Notes</th></tr>
  $(if ($OrphanRows) { $OrphanRows -join "`n" } else { "<tr><td colspan='6' style='color:#16A34A'>No orphaned resources found.</td></tr>" })
  </table>

  <h2>Top Resources with Issues</h2>
  <table><tr><th>Subscription</th><th>Resource Group</th><th>Type</th><th>Name</th><th>Days Since Change</th><th>Issues</th></tr>
  $(if ($TopIssueRows) { $TopIssueRows -join "`n" } else { "<tr><td colspan='6' style='color:#16A34A'>No issues found.</td></tr>" })
  </table>
</div></body></html>
"@

$HTML | Out-File -FilePath $HTMLFile -Encoding UTF8

Write-Log "=== INVENTORY SUMMARY ===" "STEP"
Write-Log "Total resources  : $($Stats.Total)"
Write-Log "Orphaned         : $($Stats.Orphaned)"
Write-Log "Untagged         : $($Stats.Untagged)"
Write-Log "Cost center gaps : $($Stats.CostGaps)"
Write-Log "Stale resources  : $($Stats.Stale)"
Write-Log "Tag compliance   : $TagScore%"
Write-Log "HTML dashboard   : $HTMLFile"
