<#
.SYNOPSIS
    Module 2: Windows Wazuh Agent Onboarding Script (Authorized Lab VM Only)

.DESCRIPTION
    Downloads and installs Wazuh Agent 4.9.0, backs up existing ossec.conf,
    applies the SOC lab Windows configuration (Security, System, Application,
    and PowerShell Operational logs), enables PowerShell Script Block Logging,
    and starts the WazuhSvc Windows service.

.EXAMPLE
    # Run in an elevated (Administrator) PowerShell terminal:
    .\install_windows_agent.ps1 -WazuhManagerIP "192.168.64.5" -AgentName "win-endpoint-01"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$WazuhManagerIP,

    [Parameter(Mandatory = $false)]
    [string]$AgentName = $env:COMPUTERNAME,

    [Parameter(Mandatory = $false)]
    [string]$WazuhVersion = "4.9.0-1"
)

$ErrorActionPreference = "Stop"

# Verify Administrator privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Please run PowerShell as Administrator."
    exit 1
}

$InstallerUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi"
$InstallerPath = "$env:TEMP\wazuh-agent-$WazuhVersion.msi"
$AgentDir = "C:\Program Files (x86)\ossec-agent"
$TargetConf = "$AgentDir\ossec.conf"
$TemplateConf = Join-Path $PSScriptRoot "ossec.conf"

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  MODULE 2: INSTALLING WAZUH WINDOWS AGENT ($AgentName)" -ForegroundColor Cyan
Write-Host "  Target Wazuh Manager: $WazuhManagerIP" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

Write-Host "[1/5] Downloading official Wazuh Agent MSI ($WazuhVersion)..."
Invoke-WebRequest -Uri $InstallerUrl -OutFile $InstallerPath

Write-Host "[2/5] Installing Wazuh Agent silently..."
Start-Process -FilePath "msiexec.exe" -Wait -ArgumentList @(
    "/i", "`"$InstallerPath`"",
    "/q",
    "WAZUH_MANAGER=`"$WazuhManagerIP`"",
    "WAZUH_AGENT_NAME=`"$AgentName`"",
    "WAZUH_REGISTRATION_SERVER=`"$WazuhManagerIP`"",
    "WAZUH_AGENT_GROUP=`"windows,soc-lab`""
)

Write-Host "[3/5] Backing up ossec.conf and applying SOC lab config..."
if (Test-Path $TargetConf) {
    $Timestamp = Get-Date -Format "yyyyMMddHHmmss"
    Copy-Item -Path $TargetConf -Destination "$TargetConf.bak.$Timestamp"
}

if (Test-Path $TemplateConf) {
    (Get-Content $TemplateConf -Raw) `
        -replace "WAZUH_MANAGER_IP", $WazuhManagerIP `
        -replace "win-endpoint-01", $AgentName |
        Set-Content -Path $TargetConf -Encoding UTF8
} else {
    Write-Warning "Template $TemplateConf not found; keeping MSI-generated ossec.conf."
}

Write-Host "[4/5] Enabling PowerShell Script Block Logging (Event ID 4104)..."
$PsLogKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
if (-not (Test-Path $PsLogKey)) {
    New-Item -Path $PsLogKey -Force | Out-Null
}
Set-ItemProperty -Path $PsLogKey -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

Write-Host "[5/5] Starting WazuhSvc service and verifying status..."
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc | Format-Table -AutoSize

Write-Host "============================================================" -ForegroundColor Green
Write-Host "[+] Windows agent installed! Verify from your Mac with:" -ForegroundColor Green
Write-Host "    .venv/bin/python tests/verify_agents.py" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
