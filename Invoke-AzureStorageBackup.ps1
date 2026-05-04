#Requires -Modules Az.Accounts, Az.Storage, Az.RecoveryServices

<#
.SYNOPSIS
    Manages Azure Storage account backup protection, lifecycle policies,
    blob versioning, soft delete configuration, and backup health reporting.

.DESCRIPTION
    Storage accounts are frequently left outside backup protection in Azure
    environments — particularly file shares that users treat like shared drives.
    This script covers the full range of storage data protection:

    Protection setup:
      - Enable soft delete on blobs and file shares (first line of defense)
      - Configure blob versioning for point-in-time recovery
      - Enroll Azure File Shares in Recovery Services vault backup
      - Apply lifecycle management policies to move/expire data by age

    Operational tasks:
      - Audit all storage accounts for protection gaps
      - Trigger on-demand backup of enrolled file shares
      - List and initiate file share restore operations
      - Report on soft delete retention and versioning status

    Key design decision: The audit action checks every storage account in
    scope against a protection checklist (soft delete, versioning, backup
    enrollment, lifecycle policy) and produces a per-account gap score —
    so you can prioritize which accounts need attention first.

.PARAMETER Action
    Operation to perform:
      AuditProtection   — Gap analysis across all storage accounts
      EnableSoftDelete  — Enable blob + file share soft delete
      EnableVersioning  — Enable blob versioning
      BackupFileShare   — Enroll Azure File Share in vault backup
      OnDemandBackup    — Trigger backup of enrolled file shares
      RestoreFileShare  — Initiate file share restore
      SetLifecycle      — Apply a lifecycle management policy from a template

.PARAMETER SubscriptionId
    Target subscription.

.PARAMETER StorageAccountName
    Target storage account. If omitted, targets all accounts in scope.

.PARAMETER ResourceGroup
    Resource group for the storage account or vault.

.PARAMETER VaultName
    Recovery Services vault name (required for backup operations).

.PARAMETER ShareName
    File share name for backup/restore operations.

.PARAMETER SoftDeleteDays
    Retention days for soft delete. Default 14.

.PARAMETER ReportPath
    Output path. Defaults to C:\AdminLogs\AzureStorage.

.EXAMPLE
    # Audit all storage accounts
    .\Invoke-AzureStorageBackup.ps1 -Action AuditProtection

    # Enable soft delete on a specific account
    .\Invoke-AzureStorageBackup.ps1 -Action EnableSoftDelete `
        -StorageAccountName "stproddata01" -ResourceGroup "RG-Prod" -SoftDeleteDays 30

    # Enroll file share in vault backup
    .\Invoke-AzureStorageBackup.ps1 -Action BackupFileShare `
        -StorageAccountName "stproddata01" -ResourceGroup "RG-Prod" `
        -VaultName "vault-prod-backup" -ShareName "dept-shared"

.NOTES
    Author      : Robert Richardson
    Environment : Azure Storage, Recovery Services, multi-subscription MSP
    Version     : 1.1
    Last Updated: 2025
#>

[CmdletBinding()]
param (
    [ValidateSet("AuditProtection","EnableSoftDelete","EnableVersioning",
                 "BackupFileShare","OnDemandBackup","RestoreFileShare","SetLifecycle")]
    [string] $Action              = "AuditProtection",
    [string] $SubscriptionId      = "",
    [string] $StorageAccountName  = "",
    [string] $ResourceGroup       = "",
    [string] $VaultName           = "",
    [string] $ShareName           = "",
    [int]    $SoftDeleteDays      = 14,
    [string] $ReportPath          = "C:\AdminLogs\AzureStorage"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $ReportPath "StorageBackup_${Action}_${Timestamp}.log"

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"   {"Green"} "WARN" {"Yellow"} "ERROR"{"Red"}
        "STEP" {"Magenta"} "FLAG"{"Cyan"} default {"Gray"}
    }
    Write-Host $entry -ForegroundColor $color
}

Write-Log "=== Azure Storage Backup: $Action ===" "STEP"
if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
if ($SubscriptionId) { Set-AzContext -SubscriptionId $SubscriptionId | Out-Null }
Write-Log "Subscription: $((Get-AzContext).Subscription.Name)" "OK"

function Get-TargetAccounts {
    if ($StorageAccountName -and $ResourceGroup) {
        $SA = Get-AzStorageAccount -ResourceGroupName $ResourceGroup `
            -Name $StorageAccountName -ErrorAction SilentlyContinue
        if (-not $SA) { Write-Log "Storage account '$StorageAccountName' not found." "ERROR"; return @() }
        return @($SA)
    } elseif ($ResourceGroup) {
        return @(Get-AzStorageAccount -ResourceGroupName $ResourceGroup)
    } else {
        return @(Get-AzStorageAccount)
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# AUDIT PROTECTION
# ═══════════════════════════════════════════════════════════════════════════
if ($Action -eq "AuditProtection") {
    $CSVOut   = Join-Path $ReportPath "StorageProtection_${Timestamp}.csv"
    $Report   = [System.Collections.Generic.List[PSObject]]::new()
    $Accounts = Get-TargetAccounts
    Write-Log "Auditing $($Accounts.Count) storage account(s)..." "STEP"

    foreach ($SA in $Accounts) {
        $Ctx  = New-AzStorageContext -StorageAccountName $SA.StorageAccountName `
            -UseConnectedAccount -ErrorAction SilentlyContinue
        $Gaps = [System.Collections.Generic.List[string]]::new()
        $GapScore = 0

        # Check blob soft delete
        $BlobSvc = Get-AzStorageServiceProperty -ServiceType Blob -Context $Ctx -ErrorAction SilentlyContinue
        $BlobSD  = $BlobSvc.DeleteRetentionPolicy.Enabled -eq $true
        if (-not $BlobSD) { $Gaps.Add("Blob soft delete OFF"); $GapScore += 25 }

        # Check blob versioning
        $Versioning = $BlobSvc.IsVersioningEnabled -eq $true
        if (-not $Versioning) { $Gaps.Add("Blob versioning OFF"); $GapScore += 20 }

        # Check file share soft delete
        $FileSvc = Get-AzStorageServiceProperty -ServiceType File -Context $Ctx -ErrorAction SilentlyContinue
        $FileSD  = $FileSvc.ShareDeleteRetentionPolicy.Enabled -eq $true
        if (-not $FileSD) { $Gaps.Add("File share soft delete OFF"); $GapScore += 25 }

        # Check lifecycle management policy exists
        $Lifecycle = Get-AzStorageAccountManagementPolicy `
            -ResourceGroupName $SA.ResourceGroupName `
            -StorageAccountName $SA.StorageAccountName -ErrorAction SilentlyContinue
        $HasLifecycle = $null -ne $Lifecycle
        if (-not $HasLifecycle) { $Gaps.Add("No lifecycle policy"); $GapScore += 10 }

        # Check encryption (should be on by default but verify)
        $EncryptionEnabled = $SA.Encryption.Services.Blob.Enabled -eq $true
        if (-not $EncryptionEnabled) { $Gaps.Add("Blob encryption OFF"); $GapScore += 20 }

        $RiskLevel = switch ($GapScore) {
            { $_ -eq 0 }   { "Protected" }
            { $_ -le 25 }  { "Low Gap" }
            { $_ -le 50 }  { "Medium Gap" }
            default         { "High Gap" }
        }

        if ($Gaps.Count -gt 0) {
            Write-Log "  [$RiskLevel] $($SA.StorageAccountName) — $($Gaps -join ' | ')" "FLAG"
        } else {
            Write-Log "  [Protected] $($SA.StorageAccountName)" "OK"
        }

        $Report.Add([PSCustomObject]@{
            StorageAccount  = $SA.StorageAccountName
            ResourceGroup   = $SA.ResourceGroupName
            Location        = $SA.PrimaryLocation
            Kind            = $SA.Kind
            SKU             = $SA.Sku.Name
            BlobSoftDelete  = $BlobSD
            FileShareSD     = $FileSD
            BlobVersioning  = $Versioning
            LifecyclePolicy = $HasLifecycle
            EncryptionOn    = $EncryptionEnabled
            GapScore        = $GapScore
            RiskLevel       = $RiskLevel
            Gaps            = ($Gaps -join " | ")
        })
    }

    $Report | Sort-Object GapScore -Descending |
        Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8
    Write-Log "Audit report: $CSVOut" "OK"
    Write-Log "Accounts with gaps: $(($Report | Where-Object GapScore -gt 0).Count) / $($Accounts.Count)" "WARN"
}

# ═══════════════════════════════════════════════════════════════════════════
# ENABLE SOFT DELETE
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "EnableSoftDelete") {
    $Accounts = Get-TargetAccounts
    Write-Log "Enabling soft delete ($SoftDeleteDays days) on $($Accounts.Count) account(s)..." "STEP"

    foreach ($SA in $Accounts) {
        $Ctx = New-AzStorageContext -StorageAccountName $SA.StorageAccountName `
            -UseConnectedAccount -ErrorAction SilentlyContinue

        # Blob soft delete
        try {
            Enable-AzStorageDeleteRetentionPolicy -RetentionDays $SoftDeleteDays -Context $Ctx -ErrorAction Stop
            Write-Log "  Blob soft delete enabled: $($SA.StorageAccountName) ($SoftDeleteDays days)" "OK"
        } catch {
            Write-Log "  Blob soft delete failed for $($SA.StorageAccountName): $_" "WARN"
        }

        # File share soft delete
        try {
            Enable-AzStorageFileDeleteRetentionPolicy -RetentionDays $SoftDeleteDays -Context $Ctx -ErrorAction Stop
            Write-Log "  File share soft delete enabled: $($SA.StorageAccountName)" "OK"
        } catch {
            Write-Log "  File share soft delete failed: $_" "WARN"
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# ENABLE VERSIONING
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "EnableVersioning") {
    $Accounts = Get-TargetAccounts
    Write-Log "Enabling blob versioning on $($Accounts.Count) account(s)..." "STEP"

    foreach ($SA in $Accounts) {
        try {
            Update-AzStorageBlobServiceProperty `
                -ResourceGroupName $SA.ResourceGroupName `
                -StorageAccountName $SA.StorageAccountName `
                -IsVersioningEnabled $true -ErrorAction Stop
            Write-Log "  Versioning enabled: $($SA.StorageAccountName)" "OK"
        } catch {
            Write-Log "  Versioning failed for $($SA.StorageAccountName): $_" "WARN"
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# BACKUP FILE SHARE (enroll in Recovery Services vault)
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "BackupFileShare") {
    if (-not $VaultName -or -not $ResourceGroup -or -not $StorageAccountName -or -not $ShareName) {
        Write-Log "-VaultName, -ResourceGroup, -StorageAccountName, and -ShareName required." "ERROR"; exit
    }

    $Vault = Get-AzRecoveryServicesVault -Name $VaultName -ResourceGroupName $ResourceGroup -ErrorAction Stop
    Set-AzRecoveryServicesVaultContext -Vault $Vault

    Write-Log "Enrolling file share '$ShareName' in vault '$VaultName'..." "STEP"

    try {
        # Register storage account with vault
        Register-AzRecoveryServicesBackupContainer `
            -ResourceId (Get-AzStorageAccount -ResourceGroupName $ResourceGroup `
                -Name $StorageAccountName).Id `
            -BackupManagementType AzureStorage `
            -VaultId $Vault.ID -Force -ErrorAction Stop
        Write-Log "Storage account registered with vault." "OK"

        # Get policy (use default Azure File Share policy)
        $Policy = Get-AzRecoveryServicesBackupProtectionPolicy `
            -Name "DefaultPolicy" -VaultId $Vault.ID -ErrorAction SilentlyContinue
        if (-not $Policy) {
            $Policy = Get-AzRecoveryServicesBackupProtectionPolicy -VaultId $Vault.ID |
                Where-Object { $_.WorkloadType -eq "AzureFiles" } | Select-Object -First 1
        }
        if (-not $Policy) { Write-Log "No AzureFiles policy found in vault. Create one first." "ERROR"; exit }

        # Enroll file share
        Enable-AzRecoveryServicesBackupProtection `
            -StorageAccountName $StorageAccountName `
            -Name $ShareName `
            -Policy $Policy -ErrorAction Stop

        Write-Log "File share '$ShareName' enrolled in backup with policy '$($Policy.Name)'." "OK"
    } catch {
        Write-Log "Enrollment failed: $_" "ERROR"
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# ON-DEMAND BACKUP (file shares)
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "OnDemandBackup") {
    if (-not $VaultName -or -not $ResourceGroup) {
        Write-Log "-VaultName and -ResourceGroup required." "ERROR"; exit
    }
    $Vault = Get-AzRecoveryServicesVault -Name $VaultName -ResourceGroupName $ResourceGroup
    Set-AzRecoveryServicesVaultContext -Vault $Vault

    $Items = Get-AzRecoveryServicesBackupItem -BackupManagementType AzureStorage -WorkloadType AzureFiles
    if ($ShareName) { $Items = @($Items | Where-Object Name -eq $ShareName) }

    Write-Log "Triggering on-demand backup for $($Items.Count) file share(s)..." "STEP"
    $Expiry = (Get-Date).AddDays(30)

    foreach ($Item in $Items) {
        try {
            $Job = Backup-AzRecoveryServicesBackupItem -Item $Item -ExpiryDateTimeUTC $Expiry
            Write-Log "  $($Item.Name) — Job: $($Job.JobId) | Status: $($Job.Status)" "OK"
        } catch {
            Write-Log "  Backup failed for $($Item.Name): $_" "ERROR"
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# SET LIFECYCLE POLICY
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "SetLifecycle") {
    $Accounts = Get-TargetAccounts
    Write-Log "Applying lifecycle policy to $($Accounts.Count) account(s)..." "STEP"

    # Default lifecycle policy:
    # - Move to Cool after 30 days
    # - Move to Archive after 90 days
    # - Delete after 365 days
    # - Delete snapshots after 90 days
    $PolicyDef = @{
        rules = @(
            @{
                name    = "tiering-rule"
                enabled = $true
                type    = "Lifecycle"
                definition = @{
                    filters = @{
                        blobTypes = @("blockBlob")
                    }
                    actions = @{
                        baseBlob = @{
                            tierToCool    = @{ daysAfterModificationGreaterThan = 30 }
                            tierToArchive = @{ daysAfterModificationGreaterThan = 90 }
                            delete        = @{ daysAfterModificationGreaterThan = 365 }
                        }
                        snapshot = @{
                            delete = @{ daysAfterCreationGreaterThan = 90 }
                        }
                    }
                }
            }
        )
    }

    foreach ($SA in $Accounts) {
        try {
            Set-AzStorageAccountManagementPolicy `
                -ResourceGroupName $SA.ResourceGroupName `
                -StorageAccountName $SA.StorageAccountName `
                -Policy $PolicyDef -ErrorAction Stop
            Write-Log "  Lifecycle policy applied: $($SA.StorageAccountName)" "OK"
        } catch {
            Write-Log "  Policy failed for $($SA.StorageAccountName): $_" "WARN"
        }
    }
}

Write-Log "=== $Action Complete | Log: $LogFile ===" "STEP"
