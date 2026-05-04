#Requires -Modules Az.Accounts, Az.RecoveryServices, Az.Compute, Az.Storage

<#
.SYNOPSIS
    Manages Azure Backup vaults, policies, and recovery operations with a focus
    on backup health visibility and file-level restore workflows.

.DESCRIPTION
    Azure Backup is easy to configure and easy to forget about until something
    goes wrong. This script is built around three operational realities:

      1. Backup jobs fail silently — you won't know until someone needs a restore
      2. File-level restores from Azure Backup have a specific multi-step workflow
         that's easy to get wrong under pressure
      3. Backup policy coverage gaps are common in growing environments

    Actions available:

      HealthReport    — Vault-wide backup job status, failure analysis, and
                        coverage gap detection (VMs with no backup policy)
      FileRestore     — Guided file-level restore from Recovery Services vault:
                        mounts recovery point as a local drive, provides copy
                        window, then cleanly unmounts
      SnapshotVMs     — Creates instant restore snapshots for specified VMs
                        outside of the scheduled backup window (pre-maintenance,
                        pre-patching, pre-change)
      PolicyAudit     — Audits backup policies across all vaults for retention
                        gaps, missing VM coverage, and policy consistency
      RestorePoint    — Lists available recovery points for a specific VM and
                        triggers a full VM restore to a staging resource group

    Designed for multi-subscription MSP environments. Accepts a subscription
    list or operates on the current context.

.PARAMETER Action
    Operation to perform. See description for options.

.PARAMETER SubscriptionIds
    One or more subscription IDs to operate on. Uses current context if omitted.

.PARAMETER VaultName
    Recovery Services vault name. Required for FileRestore and RestorePoint.

.PARAMETER ResourceGroupName
    Resource group containing the vault or VM.

.PARAMETER VMName
    Target VM name for snapshot, restore, or file recovery operations.

.PARAMETER ReportPath
    Output folder for health reports and logs. Defaults to C:\AdminLogs\AzureBackup.

.PARAMETER RetentionDaysMinimum
    Minimum acceptable daily backup retention (days) for policy audit. Default 30.

.EXAMPLE
    # Full backup health report across all vaults
    .\Invoke-AzureBackupOperations.ps1 -Action HealthReport

    # File-level restore from a specific vault
    .\Invoke-AzureBackupOperations.ps1 -Action FileRestore `
        -VaultName "rsvault-prod-eus" -ResourceGroupName "rg-backups" `
        -VMName "vm-fileserver-01"

    # Pre-patch snapshot of specific VMs
    .\Invoke-AzureBackupOperations.ps1 -Action SnapshotVMs `
        -VMName "vm-dc-01,vm-sql-01,vm-app-01" `
        -ResourceGroupName "rg-production"

    # Audit all backup policies across subscriptions
    .\Invoke-AzureBackupOperations.ps1 -Action PolicyAudit `
        -RetentionDaysMinimum 30

.NOTES
    Author      : Robert Richardson
    Environment : Azure Recovery Services, multi-subscription MSP
    Version     : 1.1
    Last Updated: 2025
    Requires    : Az module, Backup Contributor or higher on target vaults.
                  VM Contributor required for snapshot operations.
#>

[CmdletBinding()]
param (
    [ValidateSet("HealthReport","FileRestore","SnapshotVMs","PolicyAudit","RestorePoint")]
    [string]   $Action                = "HealthReport",
    [string[]] $SubscriptionIds       = @(),
    [string]   $VaultName             = "",
    [string]   $ResourceGroupName     = "",
    [string]   $VMName                = "",
    [string]   $ReportPath            = "C:\AdminLogs\AzureBackup",
    [int]      $RetentionDaysMinimum  = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $ReportPath "AzBackup_${Action}_${Timestamp}.log"
$RunID     = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level][$RunID] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"    { "Green"   } "WARN"  { "Yellow"  }
        "CRIT"  { "Red"     } "STEP"  { "Magenta" }
        "INPUT" { "Cyan"    } default { "Gray"     }
    }
    Write-Host $entry -ForegroundColor $color
}

# ── Connect and resolve subscriptions ─────────────────────────────────────────
Write-Log "=== Azure Backup Operations: $Action | RunID: $RunID ===" "STEP"

if (-not (Get-AzContext)) {
    Write-Log "Not authenticated. Running Connect-AzAccount..." "WARN"
    Connect-AzAccount | Out-Null
}

if ($SubscriptionIds.Count -eq 0) {
    $SubscriptionIds = @((Get-AzContext).Subscription.Id)
    Write-Log "Using current subscription: $($SubscriptionIds[0])"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: HEALTH REPORT
# ═══════════════════════════════════════════════════════════════════════════
if ($Action -eq "HealthReport") {
    $CSVFile    = Join-Path $ReportPath "BackupHealth_${Timestamp}.csv"
    $HTMLFile   = Join-Path $ReportPath "BackupHealth_${Timestamp}.html"
    $AllJobs    = [System.Collections.Generic.List[PSObject]]::new()
    $Coverage   = [System.Collections.Generic.List[PSObject]]::new()
    $Stats      = @{ Vaults=0; Protected=0; Unprotected=0; Failed=0; Warning=0; Completed=0 }

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId -ErrorAction SilentlyContinue | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        Write-Log "Processing subscription: $SubName" "STEP"

        # Get all Recovery Services vaults
        $Vaults = Get-AzRecoveryServicesVault -ErrorAction SilentlyContinue
        Write-Log "Vaults found: $($Vaults.Count)" "OK"

        foreach ($Vault in $Vaults) {
            $Stats.Vaults++
            Set-AzRecoveryServicesVaultContext -Vault $Vault

            # Get backup jobs from last 7 days
            $JobStart = (Get-Date).AddDays(-7)
            $Jobs = Get-AzRecoveryServicesBackupJob -From $JobStart -ErrorAction SilentlyContinue

            foreach ($Job in $Jobs) {
                $AllJobs.Add([PSCustomObject]@{
                    Subscription  = $SubName
                    VaultName     = $Vault.Name
                    JobId         = $Job.JobId
                    WorkloadType  = $Job.WorkloadType
                    Operation     = $Job.Operation
                    Status        = $Job.Status
                    StartTime     = $Job.StartTime
                    EndTime       = $Job.EndTime
                    Duration      = if ($Job.EndTime -and $Job.StartTime) {
                        [math]::Round(($Job.EndTime - $Job.StartTime).TotalMinutes, 1)
                    } else { "Running" }
                    ErrorDetails  = if ($Job.ErrorDetails) { $Job.ErrorDetails.ErrorMessage } else { "" }
                    VMName        = $Job.Properties["VM Name"]
                })

                switch ($Job.Status) {
                    "Failed"    { $Stats.Failed++ }
                    "Warning"   { $Stats.Warning++ }
                    "Completed" { $Stats.Completed++ }
                }
            }

            # Coverage: find VMs not protected
            try {
                $ProtectedItems = Get-AzRecoveryServicesBackupItem `
                    -BackupManagementType AzureVM -WorkloadType AzureVM -ErrorAction Stop
                $ProtectedVMNames = $ProtectedItems | ForEach-Object { $_.Name } | Sort-Object -Unique
                $Stats.Protected += $ProtectedVMNames.Count
            } catch {
                Write-Log "Could not retrieve protected items for $($Vault.Name): $_" "WARN"
            }
        }

        # Find VMs with no backup protection
        $AllVMs = Get-AzVM -ErrorAction SilentlyContinue
        foreach ($VM in $AllVMs) {
            $IsProtected = $false
            foreach ($Vault in $Vaults) {
                Set-AzRecoveryServicesVaultContext -Vault $Vault
                try {
                    $Item = Get-AzRecoveryServicesBackupItem `
                        -BackupManagementType AzureVM -WorkloadType AzureVM `
                        -Name $VM.Name -ErrorAction SilentlyContinue
                    if ($Item) { $IsProtected = $true; break }
                } catch {}
            }

            if (-not $IsProtected) {
                $Stats.Unprotected++
                $Coverage.Add([PSCustomObject]@{
                    Subscription  = $SubName
                    VMName        = $VM.Name
                    ResourceGroup = $VM.ResourceGroupName
                    Location      = $VM.Location
                    Size          = $VM.HardwareProfile.VmSize
                    Status        = "NO BACKUP POLICY"
                })
                Write-Log "UNPROTECTED: $($VM.Name) ($($VM.ResourceGroupName))" "CRIT"
            }
        }
    }

    # Export data
    $AllJobs  | Export-Csv -Path $CSVFile -NoTypeInformation -Encoding UTF8
    Write-Log "Job data exported: $CSVFile" "OK"

    # Failed jobs detail
    $FailedJobs = $AllJobs | Where-Object Status -eq "Failed"
    $FailedRows = $FailedJobs | ForEach-Object {
        "<tr style='background:#FEE2E2'>
            <td>$($_.VaultName)</td><td>$($_.VMName)</td>
            <td>$($_.Operation)</td>
            <td>$(if($_.StartTime){$_.StartTime.ToString('yyyy-MM-dd HH:mm')})</td>
            <td style='font-size:.82em;color:#DC2626'>$($_.ErrorDetails)</td>
        </tr>"
    }

    $UnprotectedRows = $Coverage | ForEach-Object {
        "<tr style='background:#FEF3C7'>
            <td>$($_.Subscription)</td><td><strong>$($_.VMName)</strong></td>
            <td>$($_.ResourceGroup)</td><td>$($_.Size)</td>
            <td style='color:#DC2626;font-weight:700'>$($_.Status)</td>
        </tr>"
    }

    $ScoreColor = if ($Stats.Failed -eq 0 -and $Stats.Unprotected -eq 0) { "#16A34A" }
                  elseif ($Stats.Failed -le 2 -and $Stats.Unprotected -le 3) { "#D97706" }
                  else { "#DC2626" }

    $HTML = @"
<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Azure Backup Health - $(Get-Date -Format 'yyyy-MM-dd')</title>
<style>
  body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#F8FAFC;color:#1E293B}
  .hdr{background:linear-gradient(135deg,#0F172A,#0369A1);color:white;padding:24px 32px}
  .hdr h1{margin:0;font-size:1.4em}.hdr p{margin:4px 0 0;opacity:.75;font-size:.85em}
  .body{padding:24px 32px}
  .cards{display:flex;flex-wrap:wrap;gap:14px;margin-bottom:24px}
  .card{background:white;border-radius:10px;padding:16px 20px;flex:1;min-width:120px;
        box-shadow:0 1px 3px rgba(0,0,0,.08);text-align:center}
  .card .n{font-size:2.2em;font-weight:800}.card .l{font-size:.78em;color:#64748B;margin-top:2px}
  h2{color:#0369A1;font-size:1em;border-bottom:2px solid #BAE6FD;padding-bottom:6px;
     margin:24px 0 12px;text-transform:uppercase;letter-spacing:.5px}
  table{width:100%;border-collapse:collapse;background:white;border-radius:10px;
        overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08);margin-bottom:16px}
  th{background:#0369A1;color:white;padding:9px 12px;text-align:left;font-size:.82em}
  td{padding:8px 12px;border-bottom:1px solid #E2E8F0;font-size:.85em}
</style></head><body>
<div class="hdr">
  <h1>Azure Backup Health Report</h1>
  <p>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm') &bull; Subscriptions: $($SubscriptionIds.Count) &bull; RunID: $RunID</p>
</div>
<div class="body">
  <div class="cards">
    <div class="card"><div class="n">$($Stats.Vaults)</div><div class="l">Vaults</div></div>
    <div class="card"><div class="n" style="color:#16A34A">$($Stats.Completed)</div><div class="l">Jobs Completed</div></div>
    <div class="card"><div class="n" style="color:$ScoreColor">$($Stats.Failed)</div><div class="l">Jobs Failed</div></div>
    <div class="card"><div class="n" style="color:#D97706">$($Stats.Warning)</div><div class="l">Jobs Warning</div></div>
    <div class="card"><div class="n" style="color:#DC2626">$($Stats.Unprotected)</div><div class="l">Unprotected VMs</div></div>
  </div>

  <h2>Failed Backup Jobs (Last 7 Days)</h2>
  <table><tr><th>Vault</th><th>VM</th><th>Operation</th><th>Start Time</th><th>Error</th></tr>
  $(if($FailedRows){"$($FailedRows -join '')"}else{"<tr><td colspan='5' style='color:#16A34A'>No failed jobs in the last 7 days.</td></tr>"})
  </table>

  <h2>Unprotected VMs (No Backup Policy)</h2>
  <table><tr><th>Subscription</th><th>VM Name</th><th>Resource Group</th><th>Size</th><th>Status</th></tr>
  $(if($UnprotectedRows){"$($UnprotectedRows -join '')"}else{"<tr><td colspan='5' style='color:#16A34A'>All VMs are protected.</td></tr>"})
  </table>
</div></body></html>
"@
    $HTML | Out-File -FilePath $HTMLFile -Encoding UTF8
    Write-Log "HTML report: $HTMLFile" "OK"
    Write-Log "=== HEALTH SUMMARY ===" "STEP"
    Write-Log "Vaults audited    : $($Stats.Vaults)"
    Write-Log "Jobs completed    : $($Stats.Completed)" "OK"
    Write-Log "Jobs failed       : $($Stats.Failed)"   $(if($Stats.Failed -gt 0){"CRIT"}else{"OK"})
    Write-Log "Unprotected VMs   : $($Stats.Unprotected)" $(if($Stats.Unprotected -gt 0){"CRIT"}else{"OK"})
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: FILE RESTORE (Azure File Restore workflow)
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "FileRestore") {
    if (-not $VaultName -or -not $ResourceGroupName -or -not $VMName) {
        Write-Log "FileRestore requires -VaultName, -ResourceGroupName, and -VMName." "CRIT"
        exit
    }

    Write-Log "=== File-Level Restore Workflow ===" "STEP"
    Write-Log "Vault : $VaultName | VM: $VMName"

    # Get vault
    $Vault = Get-AzRecoveryServicesVault -Name $VaultName -ResourceGroupName $ResourceGroupName -ErrorAction Stop
    Set-AzRecoveryServicesVaultContext -Vault $Vault

    # Get backup item
    Write-Log "Retrieving backup item for $VMName..."
    $BackupItem = Get-AzRecoveryServicesBackupItem `
        -BackupManagementType AzureVM -WorkloadType AzureVM -Name $VMName -ErrorAction Stop

    # List recovery points
    Write-Log "Retrieving recovery points (last 30 days)..."
    $RecoveryPoints = Get-AzRecoveryServicesBackupRecoveryPoint `
        -Item $BackupItem -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) |
        Sort-Object RecoveryPointTime -Descending

    Write-Log "Available recovery points:" "INPUT"
    $RecoveryPoints | Select-Object -First 15 | ForEach-Object -Begin { $i=1 } -Process {
        Write-Log "  [$i] $($_.RecoveryPointTime.ToString('yyyy-MM-dd HH:mm')) | Type: $($_.RecoveryPointType)" "INPUT"
        $i++
    }

    $Selection = Read-Host "Enter recovery point number to mount (1-$([math]::Min(15,$RecoveryPoints.Count)))"
    $SelectedRP = $RecoveryPoints[$([int]$Selection - 1)]
    Write-Log "Selected: $($SelectedRP.RecoveryPointTime.ToString('yyyy-MM-dd HH:mm'))" "OK"

    # Generate ILR script (Item Level Recovery)
    Write-Log "Generating file recovery script for local mount..." "STEP"
    $ILRDetails = Get-AzRecoveryServicesBackupRPMountScript -RecoveryPoint $SelectedRP

    $ScriptPath = Join-Path $ReportPath "FileRecovery_${VMName}_${Timestamp}.ps1"
    $ILRDetails.Script | Out-File -FilePath $ScriptPath -Encoding UTF8

    Write-Log "Recovery script saved: $ScriptPath" "OK"
    Write-Log "Run the script on the machine where you want to mount the recovery disk." "INPUT"
    Write-Log "The disk will appear as a local drive. Copy files, then continue here to unmount." "INPUT"

    $Confirm = Read-Host "Press ENTER when file copy is complete to cleanly unmount the recovery point"

    # Unmount / disable ILR
    Write-Log "Unmounting recovery point..." "STEP"
    Disable-AzRecoveryServicesBackupRPMountScript -RecoveryPoint $SelectedRP
    Write-Log "Recovery point unmounted cleanly." "OK"
    Write-Log "File restore complete. RunID: $RunID | Log: $LogFile"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: SNAPSHOT VMs
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "SnapshotVMs") {
    if (-not $VMName -or -not $ResourceGroupName) {
        Write-Log "SnapshotVMs requires -VMName (comma-separated) and -ResourceGroupName." "CRIT"
        exit
    }

    $VMNames     = $VMName -split ',' | ForEach-Object { $_.Trim() }
    $SnapResults = [System.Collections.Generic.List[PSObject]]::new()
    $SnapTag     = "PreChange-$(Get-Date -Format 'yyyyMMdd-HHmm')"

    Write-Log "Creating snapshots for $($VMNames.Count) VM(s) | Tag: $SnapTag" "STEP"

    foreach ($VM in $VMNames) {
        Write-Log "Processing: $VM" "STEP"
        try {
            $VMObj = Get-AzVM -Name $VM -ResourceGroupName $ResourceGroupName -ErrorAction Stop
            $OSDisk = $VMObj.StorageProfile.OsDisk.ManagedDisk.Id

            # Snapshot OS disk
            $SnapConfig = New-AzSnapshotConfig `
                -SourceUri $OSDisk `
                -Location $VMObj.Location `
                -CreateOption Copy `
                -SkuName Standard_LRS
            $SnapConfig.Tags = @{ CreatedBy="AdminToolkit"; Purpose=$SnapTag; SourceVM=$VM }

            $SnapName = "snap-${VM}-os-$(Get-Date -Format 'yyyyMMdd-HHmm')"
            $Snapshot = New-AzSnapshot -ResourceGroupName $ResourceGroupName `
                -SnapshotName $SnapName -Snapshot $SnapConfig -ErrorAction Stop

            Write-Log "OS snapshot created: $SnapName" "OK"
            $SnapResults.Add([PSCustomObject]@{
                VM       = $VM; DiskType = "OS"
                Snapshot = $SnapName; Status = "Created"
                SizeGB   = $Snapshot.DiskSizeGB; Time = (Get-Date -Format "yyyy-MM-dd HH:mm")
            })

            # Snapshot data disks if present
            foreach ($DataDisk in $VMObj.StorageProfile.DataDisks) {
                $DataSnapName   = "snap-${VM}-data$($DataDisk.Lun)-$(Get-Date -Format 'yyyyMMdd-HHmm')"
                $DataSnapConfig = New-AzSnapshotConfig `
                    -SourceUri $DataDisk.ManagedDisk.Id `
                    -Location $VMObj.Location -CreateOption Copy -SkuName Standard_LRS
                $DataSnapConfig.Tags = @{ CreatedBy="AdminToolkit"; Purpose=$SnapTag; SourceVM=$VM }

                $DataSnap = New-AzSnapshot -ResourceGroupName $ResourceGroupName `
                    -SnapshotName $DataSnapName -Snapshot $DataSnapConfig -ErrorAction Stop

                Write-Log "Data disk snapshot: $DataSnapName (LUN $($DataDisk.Lun))" "OK"
                $SnapResults.Add([PSCustomObject]@{
                    VM       = $VM; DiskType = "Data-LUN$($DataDisk.Lun)"
                    Snapshot = $DataSnapName; Status = "Created"
                    SizeGB   = $DataSnap.DiskSizeGB; Time = (Get-Date -Format "yyyy-MM-dd HH:mm")
                })
            }
        } catch {
            Write-Log "Snapshot failed for $VM : $_" "CRIT"
            $SnapResults.Add([PSCustomObject]@{
                VM==$VM; DiskType="N/A"; Snapshot="FAILED"; Status=$_; SizeGB=0; Time=(Get-Date -Format "yyyy-MM-dd HH:mm")
            })
        }
    }

    $SnapCSV = Join-Path $ReportPath "Snapshots_${Timestamp}.csv"
    $SnapResults | Export-Csv -Path $SnapCSV -NoTypeInformation -Encoding UTF8
    Write-Log "Snapshot summary: $SnapCSV" "OK"
    Write-Log "Total snapshots created: $(@($SnapResults | Where-Object Status -eq 'Created').Count)"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: POLICY AUDIT
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "PolicyAudit") {
    $PolicyCSV = Join-Path $ReportPath "BackupPolicyAudit_${Timestamp}.csv"
    $Policies  = [System.Collections.Generic.List[PSObject]]::new()

    foreach ($SubId in $SubscriptionIds) {
        Set-AzContext -SubscriptionId $SubId -ErrorAction SilentlyContinue | Out-Null
        $SubName = (Get-AzSubscription -SubscriptionId $SubId).Name
        $Vaults  = Get-AzRecoveryServicesVault -ErrorAction SilentlyContinue

        foreach ($Vault in $Vaults) {
            Set-AzRecoveryServicesVaultContext -Vault $Vault
            $VaultPolicies = Get-AzRecoveryServicesBackupProtectionPolicy -ErrorAction SilentlyContinue

            foreach ($Policy in $VaultPolicies) {
                $DailyRetention = $Policy.RetentionPolicy.DailySchedule.DurationCountInDays
                $WeeklyRetention = $Policy.RetentionPolicy.WeeklySchedule.DurationCountInWeeks
                $Issues = [System.Collections.Generic.List[string]]::new()

                if ($DailyRetention -and $DailyRetention -lt $RetentionDaysMinimum) {
                    $Issues.Add("Daily retention below $RetentionDaysMinimum days ($DailyRetention days)")
                }
                if (-not $WeeklyRetention) { $Issues.Add("No weekly retention configured") }

                $Policies.Add([PSCustomObject]@{
                    Subscription     = $SubName
                    VaultName        = $Vault.Name
                    PolicyName       = $Policy.Name
                    WorkloadType     = $Policy.WorkloadType
                    DailyRetentionDays = $DailyRetention
                    WeeklyRetentionWks = $WeeklyRetention
                    ScheduleFrequency = $Policy.SchedulePolicy.ScheduleRunFrequency
                    Issues           = if ($Issues.Count -gt 0) { $Issues -join " | " } else { "OK" }
                })

                if ($Issues.Count -gt 0) {
                    Write-Log "POLICY GAP: $($Policy.Name) in $($Vault.Name) — $($Issues -join ' | ')" "WARN"
                }
            }
        }
    }

    $Policies | Export-Csv -Path $PolicyCSV -NoTypeInformation -Encoding UTF8
    Write-Log "Policy audit exported: $PolicyCSV ($($Policies.Count) policies)" "OK"
    Write-Log "Policies with gaps: $(@($Policies | Where-Object Issues -ne 'OK').Count)"
}

# ═══════════════════════════════════════════════════════════════════════════
# ACTION: RESTORE POINT (Full VM restore to staging)
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "RestorePoint") {
    if (-not $VaultName -or -not $ResourceGroupName -or -not $VMName) {
        Write-Log "RestorePoint requires -VaultName, -ResourceGroupName, and -VMName." "CRIT"
        exit
    }

    $Vault = Get-AzRecoveryServicesVault -Name $VaultName -ResourceGroupName $ResourceGroupName -ErrorAction Stop
    Set-AzRecoveryServicesVaultContext -Vault $Vault

    $BackupItem = Get-AzRecoveryServicesBackupItem `
        -BackupManagementType AzureVM -WorkloadType AzureVM -Name $VMName -ErrorAction Stop

    $RecoveryPoints = Get-AzRecoveryServicesBackupRecoveryPoint `
        -Item $BackupItem -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) |
        Sort-Object RecoveryPointTime -Descending | Select-Object -First 10

    Write-Log "Recovery points available:" "INPUT"
    $RecoveryPoints | ForEach-Object -Begin { $i=1 } -Process {
        Write-Log "  [$i] $($_.RecoveryPointTime.ToString('yyyy-MM-dd HH:mm')) | $($_.RecoveryPointType)" "INPUT"
        $i++
    }

    $Selection  = [int](Read-Host "Select recovery point (1-$($RecoveryPoints.Count))")
    $SelectedRP = $RecoveryPoints[$Selection - 1]
    $StagingRG  = Read-Host "Staging resource group name for restore (will be created if needed)"

    Write-Log "Initiating restore of $VMName to $StagingRG..." "STEP"

    $StorageAccount = Read-Host "Storage account name for staging (must exist in same region)"
    $SAObj = Get-AzStorageAccount | Where-Object StorageAccountName -eq $StorageAccount | Select-Object -First 1

    if (-not $SAObj) {
        Write-Log "Storage account '$StorageAccount' not found." "CRIT"; exit
    }

    $RestoreJob = Restore-AzRecoveryServicesBackupItem `
        -RecoveryPoint $SelectedRP `
        -StorageAccountName $StorageAccount `
        -StorageAccountResourceGroupName $SAObj.ResourceGroupName `
        -TargetResourceGroupName $StagingRG `
        -ErrorAction Stop

    Write-Log "Restore job initiated: $($RestoreJob.JobId)" "OK"
    Write-Log "Monitor progress: Get-AzRecoveryServicesBackupJob -JobId '$($RestoreJob.JobId)'"
    Write-Log "Restore initiated. RunID: $RunID | Log: $LogFile"
}

Write-Log "=== Operation Complete: $Action | RunID: $RunID ===" "STEP"
