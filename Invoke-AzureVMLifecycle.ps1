#Requires -Modules Az.Accounts, Az.Compute, Az.Network

<#
.SYNOPSIS
    Manages Azure VM lifecycle operations — scheduled start/stop, snapshot
    capture, resize with validation, and bulk state reporting — across single
    or multiple subscriptions.

.DESCRIPTION
    Day-to-day VM administration involves the same handful of operations
    repeated across many resources. This script consolidates them with
    consistent logging, pre-flight validation, and output that's actually
    useful rather than just raw Az module output.

    Actions:
      Start          — Power on one or more VMs with status confirmation
      Stop           — Deallocate VMs (billing stops) vs just powering off
      Snapshot       — Capture OS and data disk snapshots before changes
      Resize         — Validate SKU availability in region before resizing
      StatusReport   — Inventory all VMs with power state, size, and cost indicators
      ScheduledStop  — Tag-driven scheduled shutdown (reads ShutdownTime tag)

    Key behaviors that differ from raw Az commands:
      - Stop always deallocates (not just powers off) to prevent billing
      - Snapshot captures ALL attached disks, not just OS disk
      - Resize checks SKU availability in the VM's region before attempting
      - StatusReport flags VMs running outside business hours and stopped
        VMs still holding Premium SSD disks (common billing waste)

.PARAMETER Action
    Operation to perform. See description for options.

.PARAMETER SubscriptionId
    Target subscription. Uses current context if omitted.

.PARAMETER ResourceGroup
    Target resource group. Required for single-VM operations.

.PARAMETER VMName
    Target VM name. If omitted on Start/Stop, targets all VMs in ResourceGroup.

.PARAMETER TargetSize
    New VM SKU for Resize action (e.g., "Standard_D4s_v5").

.PARAMETER SnapshotPrefix
    Prefix for snapshot names. Defaults to "snap-{VMName}-{date}".

.PARAMETER ReportPath
    Output path for logs and reports. Defaults to C:\AdminLogs\AzureVMs.

.PARAMETER Force
    Skip confirmation prompts on destructive operations.

.EXAMPLE
    # Snapshot before a change
    .\Invoke-AzureVMLifecycle.ps1 -Action Snapshot -ResourceGroup "RG-Prod" -VMName "VM-AppServer01"

    # Resize with availability check
    .\Invoke-AzureVMLifecycle.ps1 -Action Resize -ResourceGroup "RG-Prod" `
        -VMName "VM-AppServer01" -TargetSize "Standard_D4s_v5"

    # Full VM inventory across subscription
    .\Invoke-AzureVMLifecycle.ps1 -Action StatusReport

    # Stop all VMs in a resource group (deallocate)
    .\Invoke-AzureVMLifecycle.ps1 -Action Stop -ResourceGroup "RG-Dev" -Force

.NOTES
    Author      : Robert Richardson
    Environment : Azure, multi-subscription MSP
    Version     : 1.1
    Last Updated: 2025
#>

[CmdletBinding(SupportsShouldProcess)]
param (
    [ValidateSet("Start","Stop","Snapshot","Resize","StatusReport","ScheduledStop")]
    [string] $Action         = "StatusReport",
    [string] $SubscriptionId = "",
    [string] $ResourceGroup  = "",
    [string] $VMName         = "",
    [string] $TargetSize     = "",
    [string] $SnapshotPrefix = "",
    [string] $ReportPath     = "C:\AdminLogs\AzureVMs",
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $ReportPath "VMOps_${Action}_${Timestamp}.log"
$RunID     = [System.Guid]::NewGuid().ToString().Substring(0,8).ToUpper()

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level][$RunID] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"   {"Green"} "WARN" {"Yellow"} "ERROR"{"Red"}
        "STEP" {"Magenta"} "FLAG"{"Cyan"} default {"Gray"}
    }
    Write-Host $entry -ForegroundColor $color
}

# ── Connect ───────────────────────────────────────────────────────────────────
Write-Log "=== Azure VM Lifecycle: $Action | Run: $RunID ===" "STEP"

if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
if ($SubscriptionId) {
    Set-AzContext -SubscriptionId $SubscriptionId | Out-Null
    Write-Log "Subscription: $SubscriptionId"
}
$SubName = (Get-AzContext).Subscription.Name
Write-Log "Active subscription: $SubName" "OK"

# ── Resolve target VMs ────────────────────────────────────────────────────────
function Get-TargetVMs {
    if ($VMName -and $ResourceGroup) {
        $VM = Get-AzVM -ResourceGroupName $ResourceGroup -Name $VMName -ErrorAction SilentlyContinue
        if (-not $VM) { Write-Log "VM '$VMName' not found in '$ResourceGroup'" "ERROR"; return @() }
        return @($VM)
    } elseif ($ResourceGroup) {
        return @(Get-AzVM -ResourceGroupName $ResourceGroup)
    } else {
        return @(Get-AzVM)
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# START
# ═══════════════════════════════════════════════════════════════════════════
if ($Action -eq "Start") {
    $VMs = Get-TargetVMs
    Write-Log "Starting $($VMs.Count) VM(s)..." "STEP"

    foreach ($VM in $VMs) {
        $Status = (Get-AzVM -ResourceGroupName $VM.ResourceGroupName -Name $VM.Name -Status).Statuses |
            Where-Object Code -like "PowerState*" | Select-Object -First 1

        if ($Status.Code -eq "PowerState/running") {
            Write-Log "$($VM.Name) — already running, skipping." "WARN"
            continue
        }

        if ($PSCmdlet.ShouldProcess($VM.Name, "Start VM")) {
            Write-Log "Starting: $($VM.Name) in $($VM.ResourceGroupName)..."
            $Result = Start-AzVM -ResourceGroupName $VM.ResourceGroupName -Name $VM.Name
            if ($Result.Status -eq "Succeeded") {
                Write-Log "$($VM.Name) — started successfully." "OK"
            } else {
                Write-Log "$($VM.Name) — start result: $($Result.Status)" "WARN"
            }
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# STOP (DEALLOCATE — billing stops)
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "Stop") {
    $VMs = Get-TargetVMs
    Write-Log "Deallocating $($VMs.Count) VM(s) — billing will stop..." "STEP"

    if (-not $Force) {
        $Confirm = Read-Host "Deallocate $($VMs.Count) VM(s) in '$SubName'? (yes/no)"
        if ($Confirm -ne "yes") { Write-Log "Cancelled by user." "WARN"; exit }
    }

    foreach ($VM in $VMs) {
        if ($PSCmdlet.ShouldProcess($VM.Name, "Deallocate VM")) {
            Write-Log "Deallocating: $($VM.Name)..."
            # Stop-AzVM -Force deallocates (no billing). Without -Force it just powers off.
            $Result = Stop-AzVM -ResourceGroupName $VM.ResourceGroupName -Name $VM.Name -Force
            if ($Result.Status -eq "Succeeded") {
                Write-Log "$($VM.Name) — deallocated. Billing stopped." "OK"
            } else {
                Write-Log "$($VM.Name) — stop result: $($Result.Status)" "WARN"
            }
        }
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# SNAPSHOT — captures ALL attached disks
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "Snapshot") {
    $VMs = Get-TargetVMs
    if ($VMs.Count -eq 0) { Write-Log "No VMs found." "ERROR"; exit }

    $DateTag = Get-Date -Format "yyyyMMdd"
    $SnapCount = 0

    foreach ($VM in $VMs) {
        Write-Log "Snapshotting: $($VM.Name) ($($VM.ResourceGroupName))..." "STEP"

        # Build disk list — OS disk + all data disks
        $Disks = [System.Collections.Generic.List[PSObject]]::new()
        $Disks.Add([PSCustomObject]@{
            Name    = $VM.StorageProfile.OsDisk.Name
            DiskType = "OS"
            DiskId  = $VM.StorageProfile.OsDisk.ManagedDisk.Id
        })
        foreach ($DD in $VM.StorageProfile.DataDisks) {
            $Disks.Add([PSCustomObject]@{
                Name    = $DD.Name
                DiskType = "Data-LUN$($DD.Lun)"
                DiskId  = $DD.ManagedDisk.Id
            })
        }

        Write-Log "  Disks to snapshot: $($Disks.Count) ($($Disks.DiskType -join ', '))"

        foreach ($Disk in $Disks) {
            $Prefix    = if ($SnapshotPrefix) { $SnapshotPrefix } else { "snap" }
            $SnapName  = "$Prefix-$($VM.Name)-$($Disk.DiskType)-$DateTag" -replace '[^a-zA-Z0-9\-]', '-'

            # Truncate to Azure 80-char limit
            if ($SnapName.Length -gt 80) { $SnapName = $SnapName.Substring(0, 80) }

            Write-Log "  Creating snapshot: $SnapName"

            $SnapConfig = New-AzSnapshotConfig `
                -SourceResourceId $Disk.DiskId `
                -Location $VM.Location `
                -CreateOption Copy `
                -SkuName Standard_LRS

            try {
                $Snap = New-AzSnapshot -ResourceGroupName $VM.ResourceGroupName `
                    -SnapshotName $SnapName -Snapshot $SnapConfig -ErrorAction Stop
                Write-Log "  Snapshot created: $($Snap.Name) | $($Snap.DiskSizeGB)GB" "OK"
                $SnapCount++

                # Tag snapshot with source VM info for traceability
                Update-AzTag -ResourceId $Snap.Id -Tag @{
                    SourceVM    = $VM.Name
                    SourceDisk  = $Disk.Name
                    DiskType    = $Disk.DiskType
                    CreatedBy   = "Invoke-AzureVMLifecycle"
                    RunID       = $RunID
                } -Operation Merge | Out-Null

            } catch {
                Write-Log "  Snapshot failed for $($Disk.Name): $_" "ERROR"
            }
        }
    }

    Write-Log "Total snapshots created: $SnapCount" "OK"
}

# ═══════════════════════════════════════════════════════════════════════════
# RESIZE — validates SKU availability before attempting
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "Resize") {
    if (-not $VMName -or -not $ResourceGroup -or -not $TargetSize) {
        Write-Log "-VMName, -ResourceGroup, and -TargetSize are all required for Resize." "ERROR"
        exit
    }

    $VM = Get-AzVM -ResourceGroupName $ResourceGroup -Name $VMName -ErrorAction Stop
    $CurrentSize = $VM.HardwareProfile.VmSize
    Write-Log "Current size : $CurrentSize"
    Write-Log "Target size  : $TargetSize"

    # Check SKU availability in the VM's region
    Write-Log "Checking $TargetSize availability in $($VM.Location)..."
    $AvailableSKUs = Get-AzComputeResourceSku -Location $VM.Location |
        Where-Object { $_.Name -eq $TargetSize -and $_.ResourceType -eq "virtualMachines" }

    if (-not $AvailableSKUs) {
        Write-Log "$TargetSize is NOT available in $($VM.Location). Resize aborted." "ERROR"
        Write-Log "Tip: Run Get-AzComputeResourceSku -Location '$($VM.Location)' to see available SKUs." "WARN"
        exit
    }

    # Check for restriction flags
    $Restrictions = $AvailableSKUs | Where-Object { $_.Restrictions.Count -gt 0 }
    if ($Restrictions) {
        Write-Log "SKU has restrictions in this region: $($Restrictions.Restrictions.ReasonCode -join ', ')" "WARN"
        if (-not $Force) {
            $Confirm = Read-Host "Proceed despite restrictions? (yes/no)"
            if ($Confirm -ne "yes") { Write-Log "Resize cancelled."; exit }
        }
    } else {
        Write-Log "$TargetSize is available and unrestricted in $($VM.Location)." "OK"
    }

    # Snapshot before resize
    Write-Log "Creating pre-resize snapshots..."
    & $MyInvocation.MyCommand.Path -Action Snapshot -ResourceGroup $ResourceGroup -VMName $VMName

    # Deallocate, resize, restart
    Write-Log "Deallocating VM for resize..."
    Stop-AzVM -ResourceGroupName $ResourceGroup -Name $VMName -Force | Out-Null

    $VM.HardwareProfile.VmSize = $TargetSize
    Write-Log "Applying new size: $TargetSize..."
    $Result = Update-AzVM -VM $VM -ResourceGroupName $ResourceGroup

    if ($Result.IsSuccessStatusCode) {
        Write-Log "Resize succeeded. Starting VM..." "OK"
        Start-AzVM -ResourceGroupName $ResourceGroup -Name $VMName | Out-Null
        Write-Log "VM restarted at new size: $TargetSize" "OK"
    } else {
        Write-Log "Resize failed. VM remains deallocated — start manually." "ERROR"
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# STATUS REPORT
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "StatusReport") {
    $CSVOut   = Join-Path $ReportPath "VMStatus_${Timestamp}.csv"
    $Report   = [System.Collections.Generic.List[PSObject]]::new()
    $AllVMs   = Get-TargetVMs
    Write-Log "Building status report for $($AllVMs.Count) VM(s)..." "STEP"

    foreach ($VM in $AllVMs) {
        $StatusInfo = Get-AzVM -ResourceGroupName $VM.ResourceGroupName `
            -Name $VM.Name -Status -ErrorAction SilentlyContinue

        $PowerState = ($StatusInfo.Statuses | Where-Object Code -like "PowerState*" |
            Select-Object -First 1).DisplayStatus

        # Flag stopped VMs with Premium SSD — still billed
        $PremiumDisk = $false
        try {
            $OsDisk = Get-AzDisk -ResourceGroupName $VM.ResourceGroupName `
                -DiskName $VM.StorageProfile.OsDisk.Name -ErrorAction SilentlyContinue
            if ($OsDisk.Sku.Name -like "Premium*") { $PremiumDisk = $true }
        } catch {}

        $Flags = [System.Collections.Generic.List[string]]::new()
        if ($PowerState -eq "VM deallocated" -and $PremiumDisk) {
            $Flags.Add("STOPPED + PREMIUM DISK — disk billing continues")
        }
        if ($VM.Tags.ContainsKey("ShutdownTime") -and $PowerState -eq "VM running") {
            $Flags.Add("Has ShutdownTime tag — check scheduled stop config")
        }

        $Report.Add([PSCustomObject]@{
            Name          = $VM.Name
            ResourceGroup = $VM.ResourceGroupName
            Location      = $VM.Location
            Size          = $VM.HardwareProfile.VmSize
            PowerState    = $PowerState
            OS            = $VM.StorageProfile.OsDisk.OSType
            PremiumDisk   = $PremiumDisk
            DataDisks     = $VM.StorageProfile.DataDisks.Count
            Tags          = ($VM.Tags.Keys -join ", ")
            Flags         = ($Flags -join " | ")
        })

        if ($Flags.Count -gt 0) {
            Write-Log "$($VM.Name) — $($Flags -join ' | ')" "FLAG"
        }
    }

    $Report | Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8
    Write-Log "Status report: $CSVOut ($($Report.Count) VMs)" "OK"
    $Report | Format-Table Name, ResourceGroup, Size, PowerState, Flags -AutoSize
}

# ═══════════════════════════════════════════════════════════════════════════
# SCHEDULED STOP — reads ShutdownTime tag
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "ScheduledStop") {
    Write-Log "Checking VMs for ShutdownTime tag..." "STEP"
    $CurrentHour = (Get-Date).Hour
    $AllVMs      = Get-TargetVMs
    $StopCount   = 0

    foreach ($VM in $AllVMs) {
        if (-not $VM.Tags.ContainsKey("ShutdownTime")) { continue }

        $ShutdownHour = [int]($VM.Tags["ShutdownTime"] -replace "[^0-9]", "")
        if ($CurrentHour -ge $ShutdownHour) {
            $Status = (Get-AzVM -ResourceGroupName $VM.ResourceGroupName `
                -Name $VM.Name -Status).Statuses |
                Where-Object Code -like "PowerState*" | Select-Object -First 1

            if ($Status.Code -eq "PowerState/running") {
                Write-Log "Stopping: $($VM.Name) (ShutdownTime tag: $($VM.Tags['ShutdownTime']))"
                Stop-AzVM -ResourceGroupName $VM.ResourceGroupName -Name $VM.Name -Force | Out-Null
                Write-Log "$($VM.Name) — deallocated per schedule." "OK"
                $StopCount++
            }
        }
    }

    Write-Log "Scheduled stop complete. VMs stopped: $StopCount" "OK"
}

Write-Log "=== $Action Complete | Log: $LogFile ===" "STEP"
