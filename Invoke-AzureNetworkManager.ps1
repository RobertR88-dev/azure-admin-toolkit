#Requires -Modules Az.Accounts, Az.Network

<#
.SYNOPSIS
    Audits and manages Azure networking components — NSG rule analysis,
    VNet peering health, effective route inspection, and connectivity
    troubleshooting — with a focus on finding misconfigurations before
    they become incidents.

.DESCRIPTION
    Network issues in Azure are disproportionately caused by a small set
    of recurring problems: overly permissive NSG rules that crept in during
    troubleshooting and never got cleaned up, broken or asymmetric peering,
    route tables that override expected behavior, and public exposure that
    shouldn't exist.

    This script is built around finding those problems systematically
    rather than waiting for them to surface as outages.

    Actions:
      NSGAudit          — Analyze all NSGs for dangerous rules (any-source,
                          broad port ranges, internet-exposed management ports)
      PeeringHealth     — Check all VNet peerings for connected/disconnected
                          state and flag asymmetric configurations
      EffectiveRoutes   — Dump effective routes for a NIC to diagnose
                          routing issues
      ExposureReport    — Identify public IPs, internet-facing load balancers,
                          and NSG rules allowing inbound from Internet
      VNetInventory     — Full VNet/subnet inventory with address space,
                          service endpoints, and delegation status

.PARAMETER Action
    Operation to perform.

.PARAMETER SubscriptionId
    Target subscription. Uses current context if omitted.

.PARAMETER ResourceGroup
    Scope to a specific resource group. If omitted, searches entire subscription.

.PARAMETER NICName
    NIC name for EffectiveRoutes (required for that action).

.PARAMETER ReportPath
    Output path. Defaults to C:\AdminLogs\AzureNetwork.

.EXAMPLE
    # Full NSG audit
    .\Invoke-AzureNetworkManager.ps1 -Action NSGAudit

    # Check peering health
    .\Invoke-AzureNetworkManager.ps1 -Action PeeringHealth

    # Internet exposure report
    .\Invoke-AzureNetworkManager.ps1 -Action ExposureReport

    # Effective routes for a specific NIC
    .\Invoke-AzureNetworkManager.ps1 -Action EffectiveRoutes `
        -ResourceGroup "RG-Prod" -NICName "nic-appserver01"

.NOTES
    Author      : Robert Richardson
    Environment : Azure Networking, multi-subscription MSP
    Version     : 1.1
    Last Updated: 2025
#>

[CmdletBinding()]
param (
    [ValidateSet("NSGAudit","PeeringHealth","EffectiveRoutes","ExposureReport","VNetInventory")]
    [string] $Action         = "NSGAudit",
    [string] $SubscriptionId = "",
    [string] $ResourceGroup  = "",
    [string] $NICName        = "",
    [string] $ReportPath     = "C:\AdminLogs\AzureNetwork"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

if (-not (Test-Path $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile   = Join-Path $ReportPath "Network_${Action}_${Timestamp}.log"

function Write-Log {
    param([string]$Msg, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')][$Level] $Msg"
    Add-Content -Path $LogFile -Value $entry
    $color = switch ($Level) {
        "OK"     {"Green"} "WARN"  {"Yellow"} "ERROR" {"Red"}
        "STEP"   {"Magenta"} "FLAG" {"Cyan"} "DANGER"{"Red"} default {"Gray"}
    }
    Write-Host $entry -ForegroundColor $color
}

Write-Log "=== Azure Network Manager: $Action ===" "STEP"
if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
if ($SubscriptionId) { Set-AzContext -SubscriptionId $SubscriptionId | Out-Null }
Write-Log "Subscription: $((Get-AzContext).Subscription.Name)" "OK"

# Management ports that should never be open to the internet
$DangerousPorts = @(22, 3389, 5985, 5986, 1433, 3306, 5432, 27017, 6379)
$DangerousPortNames = @{ 22="SSH"; 3389="RDP"; 5985="WinRM-HTTP"; 5986="WinRM-HTTPS";
    1433="SQL Server"; 3306="MySQL"; 5432="PostgreSQL"; 27017="MongoDB"; 6379="Redis" }

# ═══════════════════════════════════════════════════════════════════════════
# NSG AUDIT
# ═══════════════════════════════════════════════════════════════════════════
if ($Action -eq "NSGAudit") {
    $CSVOut  = Join-Path $ReportPath "NSGAudit_${Timestamp}.csv"
    $Report  = [System.Collections.Generic.List[PSObject]]::new()

    $NSGs = if ($ResourceGroup) {
        Get-AzNetworkSecurityGroup -ResourceGroupName $ResourceGroup
    } else { Get-AzNetworkSecurityGroup }

    Write-Log "Auditing $($NSGs.Count) NSG(s)..." "STEP"

    foreach ($NSG in $NSGs) {
        Write-Log "NSG: $($NSG.Name) ($($NSG.ResourceGroupName))"
        $AllRules = @($NSG.SecurityRules) + @($NSG.DefaultSecurityRules)

        foreach ($Rule in ($NSG.SecurityRules)) {  # Only custom rules
            $Flags   = [System.Collections.Generic.List[string]]::new()
            $RiskScore = 0

            $SrcAny = $Rule.SourceAddressPrefix -in @("*","Any","Internet","0.0.0.0/0")
            $DstAny = $Rule.DestinationAddressPrefix -in @("*","Any","0.0.0.0/0")

            if ($Rule.Access -eq "Allow" -and $Rule.Direction -eq "Inbound") {

                # Any source allow — always flag
                if ($SrcAny) {
                    $Flags.Add("OPEN SOURCE: Allows traffic from any IP")
                    $RiskScore += 30
                }

                # Check for dangerous ports
                $Ports = @($Rule.DestinationPortRange) + @($Rule.DestinationPortRanges)
                foreach ($PortEntry in $Ports) {
                    # Port range detection (e.g., "0-65535" or "*")
                    if ($PortEntry -in @("*","0-65535","1-65535")) {
                        $Flags.Add("ALL PORTS OPEN: Rule allows all destination ports")
                        $RiskScore += 40
                        break
                    }
                    # Individual dangerous port check
                    foreach ($DPort in $DangerousPorts) {
                        if ($PortEntry -eq $DPort.ToString() -and $SrcAny) {
                            $PortName = $DangerousPortNames[$DPort]
                            $Flags.Add("INTERNET MGMT: $PortName (port $DPort) open to any source")
                            $RiskScore += 50
                        }
                    }
                }

                # Internet tag as source
                if ($Rule.SourceAddressPrefix -eq "Internet") {
                    $Flags.Add("INTERNET TAG: Source is Internet service tag")
                    $RiskScore += 20
                }
            }

            $RiskLevel = switch ($RiskScore) {
                { $_ -ge 50 } { "CRITICAL" }
                { $_ -ge 30 } { "HIGH" }
                { $_ -ge 10 } { "MEDIUM" }
                { $_ -gt 0 }  { "LOW" }
                default       { "OK" }
            }

            if ($Flags.Count -gt 0) {
                Write-Log "  [$RiskLevel] $($Rule.Name) — $($Flags -join ' | ')" $(
                    if ($RiskLevel -in "CRITICAL","HIGH") {"DANGER"} else {"FLAG"}
                )
            }

            $Report.Add([PSCustomObject]@{
                NSGName       = $NSG.Name
                ResourceGroup = $NSG.ResourceGroupName
                RuleName      = $Rule.Name
                Priority      = $Rule.Priority
                Direction     = $Rule.Direction
                Access        = $Rule.Access
                Protocol      = $Rule.Protocol
                Source        = $Rule.SourceAddressPrefix
                Destination   = $Rule.DestinationAddressPrefix
                DestPorts     = ($Rule.DestinationPortRange, ($Rule.DestinationPortRanges -join ",") | Where-Object {$_}) -join ","
                RiskScore     = $RiskScore
                RiskLevel     = $RiskLevel
                Flags         = ($Flags -join " | ")
            })
        }
    }

    $Report | Sort-Object RiskScore -Descending |
        Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8

    $CritCount = @($Report | Where-Object RiskLevel -eq "CRITICAL").Count
    $HighCount = @($Report | Where-Object RiskLevel -eq "HIGH").Count
    Write-Log "NSG audit complete. Critical: $CritCount | High: $HighCount | Report: $CSVOut" $(
        if ($CritCount -gt 0) {"DANGER"} else {"OK"}
    )
}

# ═══════════════════════════════════════════════════════════════════════════
# PEERING HEALTH
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "PeeringHealth") {
    $CSVOut = Join-Path $ReportPath "PeeringHealth_${Timestamp}.csv"
    $Report = [System.Collections.Generic.List[PSObject]]::new()

    $VNets = if ($ResourceGroup) {
        Get-AzVirtualNetwork -ResourceGroupName $ResourceGroup
    } else { Get-AzVirtualNetwork }

    Write-Log "Checking peering health across $($VNets.Count) VNet(s)..." "STEP"

    foreach ($VNet in $VNets) {
        foreach ($Peering in $VNet.VirtualNetworkPeerings) {
            $Flags = [System.Collections.Generic.List[string]]::new()

            # Both sides must be connected
            if ($Peering.PeeringState -ne "Connected") {
                $Flags.Add("STATE: $($Peering.PeeringState) — not connected")
            }

            # Sync level should be FullySynced
            if ($Peering.PeeringSyncLevel -ne "FullySynced") {
                $Flags.Add("SYNC: $($Peering.PeeringSyncLevel)")
            }

            # Check for mismatched gateway settings
            if ($Peering.AllowGatewayTransit -and $Peering.UseRemoteGateways) {
                $Flags.Add("GATEWAY CONFLICT: Both AllowGatewayTransit and UseRemoteGateways enabled")
            }

            $Level = if ($Flags.Count -gt 0) { "FLAG" } else { "OK" }
            Write-Log "  $($VNet.Name) <-> $($Peering.Name) | State: $($Peering.PeeringState) | Sync: $($Peering.PeeringSyncLevel)" $Level

            $Report.Add([PSCustomObject]@{
                VNetName          = $VNet.Name
                ResourceGroup     = $VNet.ResourceGroupName
                PeeringName       = $Peering.Name
                PeeringState      = $Peering.PeeringState
                SyncLevel         = $Peering.PeeringSyncLevel
                AllowForwarded    = $Peering.AllowForwardedTraffic
                AllowGatewayXit   = $Peering.AllowGatewayTransit
                UseRemoteGW       = $Peering.UseRemoteGateways
                RemoteVNetId      = $Peering.RemoteVirtualNetwork.Id
                Flags             = ($Flags -join " | ")
            })
        }
    }

    $Report | Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8
    $Issues = @($Report | Where-Object { $_.Flags -ne "" }).Count
    Write-Log "Peering audit complete. Issues found: $Issues | Report: $CSVOut" $(if($Issues -gt 0){"WARN"}else{"OK"})
}

# ═══════════════════════════════════════════════════════════════════════════
# EFFECTIVE ROUTES
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "EffectiveRoutes") {
    if (-not $NICName -or -not $ResourceGroup) {
        Write-Log "-NICName and -ResourceGroup required." "ERROR"; exit
    }

    $NIC = Get-AzNetworkInterface -Name $NICName -ResourceGroupName $ResourceGroup -ErrorAction Stop
    Write-Log "Retrieving effective routes for NIC: $NICName..." "STEP"

    $EffectiveRoutes = Get-AzEffectiveRouteTable -NetworkInterfaceName $NICName `
        -ResourceGroupName $ResourceGroup -ErrorAction Stop

    Write-Log "Effective routes ($($EffectiveRoutes.Value.Count) entries):" "OK"
    $EffectiveRoutes.Value | ForEach-Object {
        $Flags = if ($_.DisableBgpRoutePropagation) { "[BGP disabled]" } else { "" }
        Write-Log "  $($_.AddressPrefix -join ',') -> $($_.NextHopType) $($_.NextHopIpAddress) | $($_.Source) | $($_.State) $Flags"
    }

    $CSVOut = Join-Path $ReportPath "EffectiveRoutes_${NICName}_${Timestamp}.csv"
    $EffectiveRoutes.Value | Select-Object @{N="AddressPrefix";E={$_.AddressPrefix -join ","}},
        NextHopType, NextHopIpAddress, Source, State, DisableBgpRoutePropagation |
        Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8
    Write-Log "Routes exported: $CSVOut" "OK"
}

# ═══════════════════════════════════════════════════════════════════════════
# EXPOSURE REPORT
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "ExposureReport") {
    $CSVOut = Join-Path $ReportPath "ExposureReport_${Timestamp}.csv"
    $Report = [System.Collections.Generic.List[PSObject]]::new()

    Write-Log "Scanning for internet-exposed resources..." "STEP"

    # Public IPs
    $PIPs = if ($ResourceGroup) {
        Get-AzPublicIpAddress -ResourceGroupName $ResourceGroup
    } else { Get-AzPublicIpAddress }

    foreach ($PIP in $PIPs) {
        $AssignedTo = if ($PIP.IpConfiguration) {
            $PIP.IpConfiguration.Id -split "/" | Select-Object -Last 1
        } else { "UNASSIGNED" }

        $Report.Add([PSCustomObject]@{
            ResourceType    = "Public IP"
            Name            = $PIP.Name
            ResourceGroup   = $PIP.ResourceGroupName
            PublicIP        = $PIP.IpAddress
            AssignedTo      = $AssignedTo
            AllocationMethod= $PIP.PublicIpAllocationMethod
            SKU             = $PIP.Sku.Name
            Risk            = if ($AssignedTo -eq "UNASSIGNED") { "ORPHANED — still billing" } else { "Exposed" }
        })
        Write-Log "  PUBLIC IP: $($PIP.Name) ($($PIP.IpAddress)) -> $AssignedTo" $(if($AssignedTo -eq "UNASSIGNED"){"WARN"}else{"FLAG"})
    }

    # NSG rules allowing inbound from Internet
    $NSGs = if ($ResourceGroup) {
        Get-AzNetworkSecurityGroup -ResourceGroupName $ResourceGroup
    } else { Get-AzNetworkSecurityGroup }

    foreach ($NSG in $NSGs) {
        $InternetRules = $NSG.SecurityRules | Where-Object {
            $_.Direction -eq "Inbound" -and $_.Access -eq "Allow" -and
            $_.SourceAddressPrefix -in @("*","Internet","0.0.0.0/0","Any")
        }
        foreach ($Rule in $InternetRules) {
            $Ports = ($Rule.DestinationPortRange, ($Rule.DestinationPortRanges -join ",") | Where-Object {$_}) -join ","
            $Report.Add([PSCustomObject]@{
                ResourceType    = "NSG Inbound Rule"
                Name            = "$($NSG.Name) / $($Rule.Name)"
                ResourceGroup   = $NSG.ResourceGroupName
                PublicIP        = "N/A"
                AssignedTo      = "Ports: $Ports"
                AllocationMethod= "Priority $($Rule.Priority)"
                SKU             = "N/A"
                Risk            = "INTERNET INBOUND: $Ports open from any source"
            })
            Write-Log "  NSG INTERNET RULE: $($NSG.Name)/$($Rule.Name) — Ports: $Ports" "DANGER"
        }
    }

    $Report | Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8
    Write-Log "Exposure report: $CSVOut ($($Report.Count) exposed resources)" $(if($Report.Count -gt 0){"WARN"}else{"OK"})
}

# ═══════════════════════════════════════════════════════════════════════════
# VNET INVENTORY
# ═══════════════════════════════════════════════════════════════════════════
elseif ($Action -eq "VNetInventory") {
    $CSVOut = Join-Path $ReportPath "VNetInventory_${Timestamp}.csv"
    $Report = [System.Collections.Generic.List[PSObject]]::new()

    $VNets = if ($ResourceGroup) {
        Get-AzVirtualNetwork -ResourceGroupName $ResourceGroup
    } else { Get-AzVirtualNetwork }

    Write-Log "Inventorying $($VNets.Count) VNet(s)..." "STEP"

    foreach ($VNet in $VNets) {
        foreach ($Subnet in $VNet.Subnets) {
            $NSGAttached = if ($Subnet.NetworkSecurityGroup) {
                ($Subnet.NetworkSecurityGroup.Id -split "/")[-1]
            } else { "NONE — no NSG" }

            $RouteTable = if ($Subnet.RouteTable) {
                ($Subnet.RouteTable.Id -split "/")[-1]
            } else { "None" }

            $ServiceEPs = if ($Subnet.ServiceEndpoints.Count -gt 0) {
                ($Subnet.ServiceEndpoints | ForEach-Object { $_.Service }) -join ", "
            } else { "None" }

            $Delegations = if ($Subnet.Delegations.Count -gt 0) {
                ($Subnet.Delegations | ForEach-Object { $_.ServiceName }) -join ", "
            } else { "None" }

            $Flags = if ($NSGAttached -eq "NONE — no NSG") { "No NSG on subnet" } else { "" }

            Write-Log "  $($VNet.Name)/$($Subnet.Name) | $($Subnet.AddressPrefix) | NSG: $NSGAttached" $(
                if ($Flags) {"WARN"} else {"OK"}
            )

            $Report.Add([PSCustomObject]@{
                VNetName      = $VNet.Name
                ResourceGroup = $VNet.ResourceGroupName
                Location      = $VNet.Location
                AddressSpace  = ($VNet.AddressSpace.AddressPrefixes -join ", ")
                SubnetName    = $Subnet.Name
                SubnetPrefix  = $Subnet.AddressPrefix
                NSGAttached   = $NSGAttached
                RouteTable    = $RouteTable
                ServiceEPs    = $ServiceEPs
                Delegations   = $Delegations
                Peerings      = $VNet.VirtualNetworkPeerings.Count
                Flags         = $Flags
            })
        }
    }

    $Report | Export-Csv -Path $CSVOut -NoTypeInformation -Encoding UTF8
    $NoNSG = @($Report | Where-Object NSGAttached -like "*no NSG*").Count
    Write-Log "VNet inventory: $($Report.Count) subnets | Subnets without NSG: $NoNSG | Report: $CSVOut" $(
        if ($NoNSG -gt 0) {"WARN"} else {"OK"}
    )
}

Write-Log "=== $Action Complete | Log: $LogFile ===" "STEP"
