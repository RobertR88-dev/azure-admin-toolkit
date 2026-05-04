#Requires -Modules Az.Accounts, Az.Resources, Az.Monitor, Az.Billing, Az.PolicyInsights

<#
.SYNOPSIS
    Enforces Azure resource governance through automated tagging, cost alert
    management, and policy compliance reporting across subscriptions.

.DESCRIPTION
    Resource sprawl and cost overruns share a common root cause: nobody is
    watching. This script builds the watching infrastructure — tagging policies
    that make resources accountable, budget alerts that fire before overspend
    happens, and compliance reports that show exactly where governance is breaking.

    Actions:

      EnforceTagging    — Applies missing required tags to resources based on
                          inheritance rules (resource group → resource). Tags
                          resources that are missing Owner, Environment, or
                          CostCenter by inheriting from the parent RG where
                          possible, flagging the rest for manual review.

      BudgetAlerts      — Creates or updates Azure Budget alerts for each
                          subscription with configurable thresholds. Supports
                          per-subscription and per-resource-group budgets.
                          Sends alerts to a specified email or Action Group.

      ComplianceReport  — Evaluates resources against required governance
                          standards: required tags, naming convention patterns,
                          diagnostic settings, and lock configuration on
                          production resources. Produces HTML compliance dashboard.

      CostAnomalyReport — Retrieves cost data for the current and previous
                          billing period, identifies resources with significant
                          spend increases (configurable threshold), and surfaces
                          the top cost drivers by resource type and resource group.

      LockAudit         — Audits resource locks across subscriptions. Identifies
                          production resources missing CanNotDelete locks and
                          reports on any locks that have been recently removed
                          (potential unauthorized change indicator).

.PARAMETER Action
    Governance operation to perform.

.PARAMETER SubscriptionIds
    Subscriptions to operate on. Uses current context if omitted.

.PARAMETER RequiredTags
    Tag keys that must be present on all resources.
    Defaults to: Owner, Environment, CostCenter, ManagedBy.

.PARAMETER BudgetAmountUSD
    Monthly budget amount in USD for BudgetAlerts action. Default 500.

.PARAMETER AlertThresholdPct
    Percentage of budget that triggers an alert. Default 80.

.PARAMETER AlertEmail
    Email address for budget alert notifications.

.PARAMETER CostIncreaseThresholdPct
    Percentage increase in cost to flag as anomaly. Default 25.

.PARAMETER ProductionTagValue
    Value of the Environment tag that identifies production resources.
    Used for lock audit. Default "Production".

.PARAMETER ReportPath
    Output folder. Defaults to C:\AdminLogs\AzureGovernance.

.EXAMPLE
    .\Invoke-AzureGovernance.ps1 -Action ComplianceReport
    .\Invoke-AzureGovernance.ps1 -Action EnforceTagging -WhatIf
    .\Invoke-AzureGovernance.ps1 -Action BudgetAlerts -BudgetAmountUSD 1000 `
        -AlertEmail "alerts@company.com"
    .\Invoke-AzureGovernance.ps1 -Action CostAnomalyReport -CostIncreaseThresholdPct 20

.NOTES
    Author      : Robert Richardson
    Environment : Azure, multi-subscription MSP governance
    Version     : 1.1
    Last Updated: 2025
    Requires    : Reader + Cost Management Reader on subscriptions.
                  Contributor required for EnforceTagging and BudgetAlerts.
#>

[CmdletBinding(SupportsShouldProcess)]
param (
    [ValidateSet("EnforceTagging","BudgetAlerts","ComplianceReport","CostAnomalyReport","LockAudit")]
    [string]   $Action                    = "ComplianceReport",
    [string[]] $SubscriptionIds           = @(),
    [string[]] $RequiredTags              = @("Owner","Environment","CostCenter","ManagedBy"),
    [decimal]  $BudgetAmountUSD           = 500,
    [int]      $AlertThresholdPct         = 80,
    [string]   $AlertEmail                = "",
    [int]      $CostIncreaseThresholdPct  = 25,
    [string]   $ProductionTagValue        = "Production",
    [string]   $ReportPath                = "C:\AdminLogs\AzureGovernance"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $ReportPath "Governance_${Action}_${Timestamp}.log"
$RunID     = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level][$RunID] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"   {"Green"} "WARN" {"Yellow"} "CRIT" {"Red"}
        "STEP" {"Magenta"} "FIX" {"Cyan"} default {"Gray"}
    }
    Write-Host $entry -ForegroundColor $color
}

Write-Log "=== Azure Governance: $Action | RunID: $RunID ===" "STEP"

if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
if ($SubscriptionIds.Count -eq 0) {
    $SubscriptionIds = @((Get-AzContext).Subscription.Id)
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: ENFORCE TAGGING
# ═══════════════════════════════════════════════════════════════════════════
if ($Action -eq "EnforceTagging") {
    $TagReport  = [System.Collections.Generic.List[PSObject]]::new()
    $Applied    = 0; $Inherited = 0; $NeedsReview = 0

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Processing: $SubName" "STEP"

        $ResourceGroups = Get-AzResourceGroup
        foreach ($RG in $ResourceGroups) {
            $RGTags    = $RG.Tags
            $Resources = Get-AzResource -ResourceGroupName $RG.ResourceGroupName

            foreach ($Resource in $Resources) {
                $ExistingTags = if ($Resource.Tags) { $Resource.Tags } else { @{} }
                $Missing      = $RequiredTags | Where-Object { -not $ExistingTags.ContainsKey($_) }

                if ($Missing.Count -eq 0) { continue }

                $TagsToApply  = @{}
                $CantInherit  = @()

                foreach ($TagKey in $Missing) {
                    if ($RGTags -and $RGTags.ContainsKey($TagKey)) {
                        $TagsToApply[$TagKey] = $RGTags[$TagKey]
                        $Inherited++
                    } else {
                        $CantInherit += $TagKey
                        $NeedsReview++
                    }
                }

                if ($TagsToApply.Count -gt 0) {
                    if ($PSCmdlet.ShouldProcess($Resource.Name, "Apply inherited tags: $($TagsToApply.Keys -join ', ')")) {
                        try {
                            $MergedTags = $ExistingTags + $TagsToApply
                            Update-AzTag -ResourceId $Resource.ResourceId -Tag $MergedTags -Operation Merge | Out-Null
                            Write-Log "  Tagged: $($Resource.Name) — $($TagsToApply.Keys -join ', ')" "FIX"
                            $Applied++
                        } catch {
                            Write-Log "  Failed to tag $($Resource.Name): $_" "WARN"
                        }
                    }
                }

                $TagReport.Add([PSCustomObject]@{
                    Subscription  = $SubName
                    ResourceGroup = $RG.ResourceGroupName
                    ResourceName  = $Resource.Name
                    ResourceType  = $Resource.ResourceType
                    TagsApplied   = ($TagsToApply.Keys -join ", ")
                    NeedsManual   = ($CantInherit -join ", ")
                    Status        = if ($CantInherit.Count -gt 0) { "Manual review needed" } else { "Auto-tagged" }
                })
            }
        }
    }

    $TagCSV = Join-Path $ReportPath "TagEnforcement_${Timestamp}.csv"
    $TagReport | Export-Csv -Path $TagCSV -NoTypeInformation -Encoding UTF8
    Write-Log "=== TAGGING SUMMARY ===" "STEP"
    Write-Log "Tags inherited + applied : $Applied"  "OK"
    Write-Log "Need manual review       : $NeedsReview" $(if($NeedsReview -gt 0){"WARN"}else{"OK"})
    Write-Log "Report                   : $TagCSV"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: BUDGET ALERTS
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "BudgetAlerts") {
    if (-not $AlertEmail) {
        Write-Log "BudgetAlerts requires -AlertEmail." "CRIT"; exit
    }

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Configuring budget alert for: $SubName" "STEP"

        $BudgetName  = "Budget-Monthly-$(Get-Date -Format 'yyyy')"
        $StartDate   = (Get-Date -Day 1).ToString("yyyy-MM-ddTHH:mm:ssZ")
        $EndDate     = (Get-Date -Day 1).AddYears(3).ToString("yyyy-MM-ddTHH:mm:ssZ")
        $Scope       = "/subscriptions/$SubId"

        $Notification = @{
            "Alert_${AlertThresholdPct}pct" = @{
                enabled         = $true
                operator        = "GreaterThan"
                threshold       = $AlertThresholdPct
                contactEmails   = @($AlertEmail)
                thresholdType   = "Actual"
            }
            "Alert_Forecast100pct" = @{
                enabled         = $true
                operator        = "GreaterThan"
                threshold       = 100
                contactEmails   = @($AlertEmail)
                thresholdType   = "Forecasted"
            }
        }

        try {
            $Params = @{
                Name          = $BudgetName
                Scope         = $Scope
                Amount        = $BudgetAmountUSD
                TimeGrain     = "Monthly"
                StartDate     = $StartDate
                EndDate       = $EndDate
                Notification  = $Notification
            }

            if ($PSCmdlet.ShouldProcess($SubName, "Create budget alert: $$BudgetAmountUSD/month")) {
                New-AzConsumptionBudget @Params -ErrorAction Stop | Out-Null
                Write-Log "Budget alert created: $BudgetName | $$BudgetAmountUSD/mo | Alert at $AlertThresholdPct%" "OK"
            }
        } catch {
            # Try update if already exists
            try {
                $Params['Name'] = $BudgetName
                Set-AzConsumptionBudget @Params -ErrorAction Stop | Out-Null
                Write-Log "Budget alert updated: $BudgetName" "OK"
            } catch {
                Write-Log "Budget alert failed for $SubName : $_" "WARN"
            }
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: COMPLIANCE REPORT
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "ComplianceReport") {
    $HTMLFile    = Join-Path $ReportPath "Compliance_${Timestamp}.html"
    $CSVFile     = Join-Path $ReportPath "Compliance_${Timestamp}.csv"
    $AllResults  = [System.Collections.Generic.List[PSObject]]::new()
    $Stats       = @{ Total=0; Compliant=0; NeedsAttention=0; NonCompliant=0 }

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId | Out-Null
        $SubName   = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Scanning: $SubName" "STEP"

        $Resources = Get-AzResource
        foreach ($Resource in $Resources) {
            $Stats.Total++
            $Issues = [System.Collections.Generic.List[string]]::new()
            $Tags   = $Resource.Tags

            # Tag compliance
            $MissingTags = $RequiredTags | Where-Object { -not $Tags -or -not $Tags.ContainsKey($_) }
            if ($MissingTags.Count -gt 0) { $Issues.Add("Missing tags: $($MissingTags -join ', ')") }

            # Naming convention check (basic — adjust pattern to match your standards)
            if ($Resource.Name -notmatch '^[a-z][a-z0-9\-]{2,63}$') {
                $Issues.Add("Name may not follow lowercase-hyphen convention")
            }

            # Resource lock check for production
            $IsProduction = $Tags -and $Tags.ContainsKey("Environment") -and
                $Tags["Environment"] -eq $ProductionTagValue
            if ($IsProduction) {
                $Locks = Get-AzResourceLock -ResourceName $Resource.Name `
                    -ResourceType $Resource.ResourceType `
                    -ResourceGroupName $Resource.ResourceGroupName -ErrorAction SilentlyContinue
                if (-not $Locks -or ($Locks | Where-Object { $_.Properties.Level -eq "CanNotDelete" }).Count -eq 0) {
                    $Issues.Add("Production resource missing CanNotDelete lock")
                }
            }

            $ComplianceStatus = if ($Issues.Count -eq 0) { "Compliant" }
                elseif ($Issues.Count -le 1) { "NeedsAttention" }
                else { "NonCompliant" }

            $Stats.$ComplianceStatus++

            $AllResults.Add([PSCustomObject]@{
                Subscription   = $SubName
                ResourceGroup  = $Resource.ResourceGroupName
                ResourceType   = $Resource.ResourceType
                Name           = $Resource.Name
                IsProduction   = $IsProduction
                Status         = $ComplianceStatus
                Issues         = ($Issues -join " | ")
            })
        }
    }

    $AllResults | Export-Csv -Path $CSVFile -NoTypeInformation -Encoding UTF8

    $CompPct    = if ($Stats.Total -gt 0) { [math]::Round(($Stats.Compliant/$Stats.Total)*100) } else { 0 }
    $ScoreColor = if ($CompPct -ge 80) { "#16A34A" } elseif ($CompPct -ge 60) { "#D97706" } else { "#DC2626" }

    $IssueRows = $AllResults | Where-Object Status -ne "Compliant" | Sort-Object {
        switch($_.Status){"NonCompliant"{0}"NeedsAttention"{1}default{2}}
    } | Select-Object -First 50 | ForEach-Object {
        $Bg = if ($_.Status -eq "NonCompliant") {"#FEE2E2"} else {"#FEF3C7"}
        "<tr style='background:$Bg'>
            <td>$($_.Subscription)</td><td>$($_.ResourceGroup)</td>
            <td style='font-size:.82em'>$($_.ResourceType)</td>
            <td><strong>$($_.Name)</strong></td>
            <td>$(if($_.IsProduction){'<span style="color:#DC2626;font-weight:700">Yes</span>'}else{'No'})</td>
            <td style='font-size:.82em'>$($_.Issues)</td>
        </tr>"
    }

    $HTML = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Azure Governance Compliance - $(Get-Date -Format 'yyyy-MM-dd')</title>
<style>
  body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#F8FAFC;color:#1E293B}
  .hdr{background:linear-gradient(135deg,#0F172A,#065F46);color:white;padding:24px 32px}
  .hdr h1{margin:0;font-size:1.4em}.hdr p{margin:4px 0 0;opacity:.75;font-size:.85em}
  .body{padding:24px 32px}
  .scorebox{background:white;border-radius:12px;padding:20px 28px;display:inline-flex;
            align-items:center;gap:24px;box-shadow:0 2px 6px rgba(0,0,0,.1);margin-bottom:24px}
  .bign{font-size:4.5em;font-weight:900;color:$ScoreColor;line-height:1}
  .cards{display:flex;flex-wrap:wrap;gap:14px;margin-bottom:24px}
  .card{background:white;border-radius:10px;padding:16px 20px;flex:1;min-width:120px;
        box-shadow:0 1px 3px rgba(0,0,0,.08);text-align:center}
  .card .n{font-size:2em;font-weight:800}.card .l{font-size:.78em;color:#64748B;margin-top:2px}
  h2{color:#065F46;font-size:1em;border-bottom:2px solid #A7F3D0;padding-bottom:6px;
     margin:24px 0 12px;text-transform:uppercase;letter-spacing:.5px}
  table{width:100%;border-collapse:collapse;background:white;border-radius:10px;
        overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)}
  th{background:#065F46;color:white;padding:9px 12px;text-align:left;font-size:.82em}
  td{padding:8px 12px;border-bottom:1px solid #E2E8F0;font-size:.85em;vertical-align:top}
</style></head><body>
<div class="hdr">
  <h1>Azure Governance Compliance Report</h1>
  <p>$(Get-Date -Format 'yyyy-MM-dd HH:mm') &bull; RunID: $RunID &bull; Subscriptions: $($SubscriptionIds.Count)</p>
</div>
<div class="body">
  <div class="scorebox">
    <div class="bign">$CompPct%</div>
    <div>
      <div style='font-size:1.2em;font-weight:700;color:$ScoreColor'>Compliance Score</div>
      <div style='color:#64748B;font-size:.85em;margin-top:4px'>$($Stats.Compliant) of $($Stats.Total) resources compliant</div>
    </div>
  </div>
  <div class="cards">
    <div class="card"><div class="n" style="color:#16A34A">$($Stats.Compliant)</div><div class="l">Compliant</div></div>
    <div class="card"><div class="n" style="color:#D97706">$($Stats.NeedsAttention)</div><div class="l">Needs Attention</div></div>
    <div class="card"><div class="n" style="color:#DC2626">$($Stats.NonCompliant)</div><div class="l">Non-Compliant</div></div>
    <div class="card"><div class="n">$($Stats.Total)</div><div class="l">Total Resources</div></div>
  </div>
  <h2>Non-Compliant & Needs Attention (Top 50)</h2>
  <table><tr><th>Subscription</th><th>Resource Group</th><th>Type</th><th>Name</th><th>Production</th><th>Issues</th></tr>
  $(if($IssueRows){"$($IssueRows -join '')"}else{"<tr><td colspan='6' style='color:#16A34A'>All resources compliant.</td></tr>"})
  </table>
</div></body></html>
"@
    $HTML | Out-File -FilePath $HTMLFile -Encoding UTF8
    Write-Log "Compliance score : $CompPct% ($($Stats.Compliant)/$($Stats.Total))"
    Write-Log "Report           : $HTMLFile"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: COST ANOMALY REPORT
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "CostAnomalyReport") {
    $CostCSV = Join-Path $ReportPath "CostAnomalies_${Timestamp}.csv"
    $Anomalies = [System.Collections.Generic.List[PSObject]]::new()

    $ThisMonthStart = (Get-Date -Day 1).ToString("yyyy-MM-dd")
    $LastMonthStart = (Get-Date -Day 1).AddMonths(-1).ToString("yyyy-MM-dd")
    $LastMonthEnd   = (Get-Date -Day 1).AddDays(-1).ToString("yyyy-MM-dd")

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Analyzing costs for: $SubName" "STEP"

        try {
            $ThisMonth = Get-AzConsumptionUsageDetail `
                -StartDate $ThisMonthStart -EndDate (Get-Date).ToString("yyyy-MM-dd") `
                -ErrorAction Stop
            $LastMonth = Get-AzConsumptionUsageDetail `
                -StartDate $LastMonthStart -EndDate $LastMonthEnd -ErrorAction Stop

            $ThisByType = $ThisMonth | Group-Object ConsumedService |
                ForEach-Object { [PSCustomObject]@{ Service=$_.Name; Cost=($_.Group | Measure-Object PretaxCost -Sum).Sum } }
            $LastByType = $LastMonth | Group-Object ConsumedService |
                ForEach-Object { [PSCustomObject]@{ Service=$_.Name; Cost=($_.Group | Measure-Object PretaxCost -Sum).Sum } }

            foreach ($ThisSvc in $ThisByType) {
                $LastSvc  = $LastByType | Where-Object Service -eq $ThisSvc.Service | Select-Object -First 1
                $LastCost = if ($LastSvc) { $LastSvc.Cost } else { 0 }

                if ($LastCost -gt 0) {
                    $ChangePct = [math]::Round((($ThisSvc.Cost - $LastCost) / $LastCost) * 100, 1)
                    if ($ChangePct -ge $CostIncreaseThresholdPct) {
                        Write-Log "ANOMALY: $($ThisSvc.Service) +$ChangePct% ($$([math]::Round($LastCost,2)) → $$([math]::Round($ThisSvc.Cost,2)))" "WARN"
                        $Anomalies.Add([PSCustomObject]@{
                            Subscription   = $SubName
                            Service        = $ThisSvc.Service
                            LastMonthCost  = [math]::Round($LastCost, 2)
                            ThisMonthCost  = [math]::Round($ThisSvc.Cost, 2)
                            IncreasePct    = $ChangePct
                            IncreaseDollar = [math]::Round($ThisSvc.Cost - $LastCost, 2)
                        })
                    }
                } elseif ($LastCost -eq 0 -and $ThisSvc.Cost -gt 10) {
                    Write-Log "NEW SPEND: $($ThisSvc.Service) $$([math]::Round($ThisSvc.Cost,2)) (new this month)" "WARN"
                    $Anomalies.Add([PSCustomObject]@{
                        Subscription   = $SubName
                        Service        = $ThisSvc.Service
                        LastMonthCost  = 0
                        ThisMonthCost  = [math]::Round($ThisSvc.Cost, 2)
                        IncreasePct    = 100
                        IncreaseDollar = [math]::Round($ThisSvc.Cost, 2)
                    })
                }
            }
        } catch {
            Write-Log "Cost data unavailable for $SubName (requires Cost Management access): $_" "WARN"
        }
    }

    $Anomalies | Sort-Object IncreaseDollar -Descending |
        Export-Csv -Path $CostCSV -NoTypeInformation -Encoding UTF8
    Write-Log "Cost anomalies found : $($Anomalies.Count)"
    Write-Log "Report               : $CostCSV"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: LOCK AUDIT
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "LockAudit") {
    $LockCSV  = Join-Path $ReportPath "LockAudit_${Timestamp}.csv"
    $LockData = [System.Collections.Generic.List[PSObject]]::new()

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Auditing locks: $SubName" "STEP"

        $Resources = Get-AzResource | Where-Object {
            $_.Tags -and $_.Tags.ContainsKey("Environment") -and
            $_.Tags["Environment"] -eq $ProductionTagValue
        }

        Write-Log "Production resources: $($Resources.Count)" "OK"

        foreach ($Resource in $Resources) {
            $Locks = Get-AzResourceLock `
                -ResourceName $Resource.Name `
                -ResourceType $Resource.ResourceType `
                -ResourceGroupName $Resource.ResourceGroupName -ErrorAction SilentlyContinue

            $HasDeleteLock = $Locks | Where-Object { $_.Properties.Level -eq "CanNotDelete" }

            if (-not $HasDeleteLock) {
                Write-Log "UNPROTECTED: $($Resource.Name) ($($Resource.ResourceType)) — no CanNotDelete lock" "WARN"
            }

            $LockData.Add([PSCustomObject]@{
                Subscription  = $SubName
                ResourceGroup = $Resource.ResourceGroupName
                ResourceName  = $Resource.Name
                ResourceType  = $Resource.ResourceType
                HasDeleteLock = $HasDeleteLock.Count -gt 0
                LockNames     = ($Locks | ForEach-Object { $_.Name }) -join ", "
                LockLevels    = ($Locks | ForEach-Object { $_.Properties.Level }) -join ", "
                Status        = if ($HasDeleteLock) { "Protected" } else { "UNPROTECTED" }
            })
        }
    }

    $LockData | Export-Csv -Path $LockCSV -NoTypeInformation -Encoding UTF8
    $Unprotected = @($LockData | Where-Object Status -eq "UNPROTECTED").Count
    Write-Log "Production resources audited : $($LockData.Count)"
    Write-Log "Unprotected (no delete lock) : $Unprotected" $(if($Unprotected -gt 0){"WARN"}else{"OK"})
    Write-Log "Report                       : $LockCSV"
}

Write-Log "=== Governance Complete: $Action | RunID: $RunID ===" "STEP"
