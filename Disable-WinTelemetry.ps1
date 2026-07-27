#Requires -Version 5.1
<#
.SYNOPSIS
    Disable Microsoft telemetry and harden privacy on Windows 11 Home.

.DESCRIPTION
    Conservative and reversible script, designed to break no application.

      Tier 1 (HKCU, no admin)        : advertising ID, personalization, history,
                                       sponsored content, cloud search...
      Tier 2 (HKLM + service, admin) : AllowTelemetry = 0 (Security level),
                                       DiagTrack service disabled.
      Tier 3 (-Aggressive, admin)    : dmwappushservice, Windows Error Reporting,
                                       Compatibility Appraiser scheduled task.
      Tier 4 (admin)                 : advanced telemetry hardening (AutoLoggers,
                                       device census, Recall/AI, Wi-Fi Sense...).

    Safety guarantees (never done by this script):
      - No hosts file modification.
      - No UWP / Store app removal.
      - No core service disabling (Search, Xbox, Update, Defender).
      - No destructive Remove-Item on system paths.
      - No registry key ownership takeover (avoids touching TrustedInstaller keys).

    Every change is backed up and restorable via -Restore.
    Compatible with Windows PowerShell 5.1 and PowerShell 7+, broad range of
    Windows 11 Home builds (21H2 -> 25H2): every target is checked before action.

.PARAMETER Apply
    Apply directly after the preview, without confirmation prompt.

.PARAMETER Preview
    Show only the preview of changes (read-only).

.PARAMETER Restore
    Restore the state recorded in the last backup.

.PARAMETER Audit
    Read-only analysis of the machine state. For each item, explains what
    Microsoft can collect and the associated risk level. Changes nothing.

.PARAMETER Aggressive
    Enable Tier 3 (more invasive, use with knowledge of the trade-offs).

.PARAMETER NoBackup
    Do not create a backup before modification (not recommended).

.PARAMETER Yes
    Automatically answer yes to prompts (used after admin relaunch).

.EXAMPLE
    .\Disable-WinTelemetry.ps1
    Preview, then confirmation, then apply.

.EXAMPLE
    .\Disable-WinTelemetry.ps1 -Preview
    Preview only (read-only).

.EXAMPLE
    .\Disable-WinTelemetry.ps1 -Apply
    Direct application (admin required for Tier 2).

.EXAMPLE
    .\Disable-WinTelemetry.ps1 -Restore
    Restore the previous state.

.LINK
    https://github.com/withmre/Disable-Windows-Telemetry

.NOTES
    MIT License. Copyright (c) 2026 contributors.
    Audit mode is 100% read-only: nothing is ever sent off the machine.

    Author signature (SHA-256 of "wmre"):
    09be9ec90ef4ad28a0442e824e4a4b03dec52017a71b28454cf192b7197883c9
    Made by wmre.
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')]    [switch]$Apply,
    [Parameter(ParameterSetName = 'Run')]    [switch]$Preview,
    [Parameter(ParameterSetName = 'Restore')][switch]$Restore,
    [Parameter(ParameterSetName = 'Audit')]  [switch]$Audit,
    [Parameter(ParameterSetName = 'Run')]    [switch]$Aggressive,
    [Parameter(ParameterSetName = 'Run')]    [switch]$NoBackup,
    [switch]$Yes
)

# ----------------------------------------------------------------------------- #
#  Global state
# ----------------------------------------------------------------------------- #
$Script:BackupDir  = Join-Path $env:LOCALAPPDATA 'WinPrivacy'
$Script:BackupFile = Join-Path $Script:BackupDir 'backup.json'
$Script:Stats = @{ Applied = 0; Skipped = 0; Errors = 0; Backup = 0 }
$Script:BackupRecords = @()

# ----------------------------------------------------------------------------- #
#  Tier definitions (data-driven: avoids code duplication).
#  Note : short human-readable label (English). Technical paths/values are
#  language-neutral. Kept out of the registry keys owned by TrustedInstaller
#  (NetCore, RadioMgr AutoLoggers) which an admin cannot write without taking
#  ownership - that would be an unnecessary collateral change.
# ----------------------------------------------------------------------------- #
$Tier1Settings = @(
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo'; Name = 'Enabled'; Value = 0; Note = 'Advertising ID' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Start_TrackProgs'; Value = 0; Note = 'Program tracking (Start)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Start_TrackDocs'; Value = 0; Note = 'Document tracking (Start)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\InputPersonalization'; Name = 'RestrictImplicitInkCollection'; Value = 1; Note = 'Ink collection' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\InputPersonalization'; Name = 'RestrictImplicitTextCollection'; Value = 1; Note = 'Typing collection' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\InputPersonalization\TrainedDataStore'; Name = 'HarvestContacts'; Value = 0; Note = 'Contact harvesting (typing)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Personalization\Settings'; Name = 'AcceptedPrivacyPolicy'; Value = 0; Note = 'Personalization policy' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy'; Name = 'TailoredExperiencesWithDisabled'; Value = 1; Note = 'Tailored experiences' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-310093Enabled'; Value = 0; Note = 'Suggestions (Settings)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338388Enabled'; Value = 0; Note = 'Suggestions (lock screen)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338389Enabled'; Value = 0; Note = 'Suggestions (timeline)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-338393Enabled'; Value = 0; Note = 'Suggestions (cloud)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353694Enabled'; Value = 0; Note = 'Suggestions (Start)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SubscribedContent-353696Enabled'; Value = 0; Note = 'Suggestions (tips)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SilentInstalledAppsEnabled'; Value = 0; Note = 'Silent sponsored app install' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SystemPaneSuggestionsEnabled'; Value = 0; Note = 'Suggestions (system pane)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'; Name = 'SoftLandingEnabled'; Value = 0; Note = 'Tips and tricks' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search'; Name = 'BingSearchEnabled'; Value = 0; Note = 'Bing search (Start)' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search'; Name = 'CortanaConsent'; Value = 0; Note = 'Cortana consent' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search'; Name = 'AllowSearchToUseLocation'; Value = 0; Note = 'Search location' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\UserProfileEngagement'; Name = 'ScoobeSystemSettingEnabled'; Value = 0; Note = 'Post-OOBE suggestions' }
)

$Tier2Settings = @(
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowTelemetry'; Value = 0; Note = 'Telemetry policy (Security)' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection'; Name = 'AllowTelemetry'; Value = 0; Note = 'AllowTelemetry mirror' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'PublishUserActivities'; Value = 0; Note = 'Activity publishing' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'UploadUserActivities'; Value = 0; Note = 'Activity upload (cloud)' }
)
$Tier2Services = @(
    @{ Name = 'DiagTrack'; StartType = 'Disabled'; Note = 'Telemetry service (Connected User Experiences)' }
)

$Tier3Settings = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting'; Name = 'Disabled'; Value = 1; Note = 'Windows Error Reporting (WER)' }
)
$Tier3Services = @(
    @{ Name = 'dmwappushservice'; StartType = 'Disabled'; Note = 'WAP push service (device telemetry)' }
)
$Tier3Tasks = @(
    @{ TaskPath = '\Microsoft\Windows\Application Experience\'; TaskName = 'Microsoft Compatibility Appraiser'; Note = 'Compatibility assessment task' }
)

$Tier4Settings = @(
    # AutoLoggers ETW (cuts trace collection upstream). NetCore and RadioMgr
    # are owned by TrustedInstaller and skipped to avoid taking key ownership.
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\AutoLogger-Diagtrack-Listener'; Name = 'Start'; Value = 0; Note = 'AutoLogger Diagtrack (telemetry traces)' }
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\Diagtrack-Listener';            Name = 'Start'; Value = 0; Note = 'Diagtrack listener' }
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\SQMLogger';                     Name = 'Start'; Value = 0; Note = 'AutoLogger SQM (software quality)' }
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\AppModel';                      Name = 'Start'; Value = 0; Note = 'AutoLogger AppModel' }
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\CloudExperienceHostOobe';       Name = 'Start'; Value = 0; Note = 'AutoLogger CloudExperienceHost' }
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\SetupPlatformTel';              Name = 'Start'; Value = 0; Note = 'AutoLogger SetupPlatform' }
    # AppCompat census
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\ClientTelemetry'; Name = 'IsCensusDisabled'; Value = 1; Note = 'Device census (hardware inventory)' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\ClientTelemetry'; Name = 'TaskEnableRun';   Value = 0; Note = 'ClientTelemetry task run' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController'; Name = 'RunsBlocked'; Value = 1; Note = 'Telemetry controller' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\AIT';             Name = 'AITEnable'; Value = 0; Note = 'Application Impact Telemetry' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat';                              Name = 'AITEnable';       Value = 0; Note = 'AITEnable (policy)' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat';                              Name = 'DisableInventory'; Value = 1; Note = 'Application inventory' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat';                              Name = 'DisableUAR';       Value = 1; Note = 'AppCompat upload (UAR)' }
    # DataCollection policy complements
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'MaxTelemetryAllowed';          Value = 0; Note = 'Telemetry ceiling (W11)' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'DisableOneSettingsDownloads';  Value = 1; Note = 'Telemetry config fetch' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'AllowDeviceNameInTelemetry';   Value = 0; Note = 'PC name sent to MS' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'LimitDiagnosticLogCollection';  Value = 1; Note = 'Diagnostic logs' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection'; Name = 'DoNotShowFeedbackNotifications'; Value = 1; Note = 'Feedback notifications' }
    # DiagTrack internal keys
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack'; Name = 'DiagTrackAuthorization';                    Value = 0; Note = 'Upload auth token' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack'; Name = 'Disabled';                                   Value = 1; Note = 'DiagTrack off flag' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack'; Name = 'DisableAutomaticTelemetryKeywordReporting';  Value = 1; Note = 'Typed keywords' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack\TestHooks'; Name = 'DisableAsimovUpload';             Value = 1; Note = 'MS upload pipeline' }
    # Recall / Windows AI
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'; Name = 'DisableAIDataAnalysis'; Value = 1; Note = 'Recall / AI analysis (machine)' }
    @{ Path = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'; Name = 'DisableAIDataAnalysis'; Value = 1; Note = 'Recall / AI analysis (user)' }
    # Wi-Fi Sense
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name = 'AutoConnectAllowedOEM'; Value = 0; Note = 'OEM auto-connect' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config'; Name = 'WiFISenseAllowed';     Value = 0; Note = 'Wi-Fi Sense' }
    # Delivery Optimization
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'; Name = 'DODownloadMode'; Value = 0; Note = 'Update upload to peers' }
    # CloudContent
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableWindowsConsumerFeatures'; Value = 1; Note = 'Sponsored apps (system)' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent'; Name = 'DisableSoftLanding';            Value = 1; Note = 'Tips and tricks (system)' }
    # CEIP / SQMClient
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\SQMClient\Windows';              Name = 'CEIPEnable'; Value = 0; Note = 'Windows CEIP' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows';     Name = 'CEIPEnable'; Value = 0; Note = 'CEIP (policy)' }
    # WER complements
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting'; Name = 'DontSendAdditionalData'; Value = 1; Note = 'Extra WER data' }
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting';          Name = 'MachineID'; Value = '{00000000-0000-0000-0000-000000000000}'; Type = 'String'; Note = 'WER machine ID' }
    # Cloud keyboard logger
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Input\Settings'; Name = 'LMDataLoggerEnabled'; Value = 0; Note = 'Language model logger' }
    # Windows Media Player
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\MediaPlayer\Preferences'; Name = 'UsageTracking';    Value = 0; Note = 'WMP usage tracking' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\MediaPlayer\Preferences'; Name = 'SendUserGUID';     Value = 0; Note = 'WMP GUID' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\MediaPlayer\Preferences'; Name = 'MetadataRetrieval'; Value = 0; Note = 'Music metadata' }
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\MediaPlayer\Preferences'; Name = 'SilentAcquisition'; Value = 0; Note = 'Silent DRM acquisition' }
    # Settings sync
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync'; Name = 'DisableSettingSync';           Value = 2; Note = 'Settings sync' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync'; Name = 'DisableSettingSyncUserOverride'; Value = 1; Note = 'Settings sync (user override)' }
    # Cortana / web search (system policy)
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'AllowCortana';   Value = 0; Note = 'Cortana (policy)' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'AllowCloudSearch'; Value = 0; Note = 'Cloud search' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search'; Name = 'DisableWebSearch';  Value = 1; Note = 'Bing web search' }
    # Copilot
    @{ Path = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'; Name = 'TurnOffWindowsCopilot'; Value = 1; Note = 'Copilot (user)' }
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'; Name = 'TurnOffWindowsCopilot'; Value = 1; Note = 'Copilot (machine)' }
)
$Tier4Services = @(
    @{ Name = 'WerSvc'; StartType = 'Disabled'; Note = 'Error reporting service (sends to MS)' }
)
$Tier4Tasks = @(
    @{ TaskPath = '\Microsoft\Windows\Application Experience\';            TaskName = 'ProgramDataUpdater';    Note = 'App Experience telemetry' }
    @{ TaskPath = '\Microsoft\Windows\Application Experience\';            TaskName = 'AITAgent';              Note = 'Application Impact agent' }
    @{ TaskPath = '\Microsoft\Windows\Customer Experience Improvement Program\'; TaskName = 'Consolidator';   Note = 'CEIP Consolidator' }
    @{ TaskPath = '\Microsoft\Windows\Customer Experience Improvement Program\'; TaskName = 'KernelCeipTask'; Note = 'CEIP Kernel' }
    @{ TaskPath = '\Microsoft\Windows\Customer Experience Improvement Program\'; TaskName = 'UsbCeip';       Note = 'CEIP USB' }
    @{ TaskPath = '\Microsoft\Windows\Feedback\Siuf\';                     TaskName = 'DmClient';              Note = 'Feedback DmClient' }
    @{ TaskPath = '\Microsoft\Windows\Feedback\Siuf\';                     TaskName = 'DmClientOnScenarioDownload'; Note = 'Feedback scenarios' }
)

# ----------------------------------------------------------------------------- #
#  Audit definitions. Each entry describes one collection point.
#  Name/Risk/Exposes/Fix are plain English.
# ----------------------------------------------------------------------------- #
$AuditChecks = @(
    @{
        Name = 'System telemetry level (AllowTelemetry)'; Risk = 'High'
        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection'
        Prop = 'AllowTelemetry'; SafeValue = 0
        Exposes = 'Hardware inventory, list of installed apps, Windows version, crash reports, system event logs, usage duration and frequency.'
        Fix = 'Tier 2 - AllowTelemetry policy = 0'
    }
    @{
        Name = 'DiagTrack service (Connected User Experiences)'; Risk = 'High'
        Kind = 'service'; Target = 'DiagTrack'; SafeValue = 'Disabled'
        Exposes = 'Actual transport of diagnostic data (extended telemetry) to Microsoft. While running, it sends in the background.'
        Fix = 'Tier 2 - DiagTrack service -> Disabled'
    }
    @{
        Name = 'Advertising ID'; Risk = 'Medium'
        Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo'; Prop = 'Enabled'; SafeValue = 0
        Exposes = 'Unique identifier used to tie your activity to targeted ads in apps and the Microsoft Store.'
        Fix = 'Tier 1 - AdvertisingInfo\Enabled = 0'
    }
    @{
        Name = 'Typing and inking personalization'; Risk = 'High'
        Path = 'HKCU:\SOFTWARE\Microsoft\InputPersonalization'; Prop = 'RestrictImplicitTextCollection'; SafeValue = 1
        Exposes = 'Keystrokes and handwriting collected to build a personal dictionary (contacts, phrases) sent to the cloud.'
        Fix = 'Tier 1 - RestrictImplicitTextCollection/Ink = 1'
    }
    @{
        Name = 'Tailored experiences (personalized ads)'; Risk = 'Medium'
        Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy'; Prop = 'TailoredExperiencesWithDisabled'; SafeValue = 1
        Exposes = 'Cross-referencing of your diagnostic data with your Microsoft identity to push personalized content and tips.'
        Fix = 'Tier 1 - TailoredExperiencesWithDisabled = 1'
    }
    @{
        Name = 'Bing web search in the Start menu'; Risk = 'Medium'
        Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Search'; Prop = 'BingSearchEnabled'; SafeValue = 0
        Exposes = 'Every search in the Start bar may be sent to Bing (web search) with an identifier. Suggestions come from the cloud.'
        Fix = 'Tier 1 - BingSearchEnabled = 0'
    }
    @{
        Name = 'Program/document tracking (Start)'; Risk = 'Low'
        Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Prop = 'Start_TrackProgs'; SafeValue = 0
        Exposes = 'Local history of apps and documents you open, used to personalize recommendations. Provides a usage profile of the computer.'
        Fix = 'Tier 1 - Start_TrackProgs/Docs = 0'
    }
    @{
        Name = 'WAP push service (dmwappushservice)'; Risk = 'Medium'
        Kind = 'service'; Target = 'dmwappushservice'; SafeValue = 'Disabled'
        Exposes = 'WAP channel reporting device info (signal strength, network type). Used by some mobile/laptop telemetry.'
        Fix = 'Tier 3 (-Aggressive) - dmwappushservice -> Disabled'
    }
    @{
        Name = 'Windows Error Reporting (WER)'; Risk = 'Medium'
        Path = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting'; Prop = 'Disabled'; SafeValue = 1
        Exposes = 'On a crash, a minidump (memory excerpt) and app context may be sent to Microsoft. May leak fragments of data.'
        Fix = 'Tier 3 (-Aggressive) - WER Disabled = 1'
    }
    @{
        Name = 'Microsoft Compatibility Appraiser task'; Risk = 'Medium'
        Kind = 'task'; TaskPath = '\Microsoft\Windows\Application Experience\'; TaskName = 'Microsoft Compatibility Appraiser'; SafeState = 'Disabled'
        Exposes = 'Scans all installed apps and devices to assess future update compatibility. Reports a detailed inventory.'
        Fix = 'Tier 3 (-Aggressive) - disable the task'
    }
    @{
        Name = 'Recall / Windows AI analysis'; Risk = 'High'
        Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'; Prop = 'DisableAIDataAnalysis'; SafeValue = 1
        Exposes = 'Recall/AI capture pilot: may periodically capture the screen and app content to index your activity locally and expose it.'
        Fix = 'Tier 4 - DisableAIDataAnalysis = 1'
    }
    @{
        Name = 'Hardware inventory sent (device census)'; Risk = 'High'
        Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\ClientTelemetry'; Prop = 'IsCensusDisabled'; SafeValue = 1
        Exposes = 'Census = full hardware inventory (CPU, RAM, disks, devices) sent to Microsoft to uniquely identify the machine.'
        Fix = 'Tier 4 - IsCensusDisabled = 1'
    }
    @{
        Name = 'Diagtrack AutoLogger (upstream ETW traces)'; Risk = 'Medium'
        Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\AutoLogger\Diagtrack-Listener'; Prop = 'Start'; SafeValue = 0
        Exposes = 'ETW trace that collects system events even before DiagTrack sends them. Cutting this source reduces available data volume.'
        Fix = 'Tier 4 - AutoLogger Diagtrack Start = 0'
    }
    @{
        Name = 'CEIP / Feedback tasks (Customer Experience)'; Risk = 'Medium'
        Kind = 'task'; TaskPath = '\Microsoft\Windows\Customer Experience Improvement Program\'; TaskName = 'Consolidator'; SafeState = 'Disabled'
        Exposes = 'Legacy usage-measurement programs (CEIP): consolidate usage habits and send them to Microsoft.'
        Fix = 'Tier 4 - disable the CEIP tasks'
    }
    @{
        Name = 'Error reporting service (WerSvc)'; Risk = 'Medium'
        Kind = 'service'; Target = 'WerSvc'; SafeValue = 'Disabled'
        Exposes = 'Service that actually transmits error reports (memory dumps) to Microsoft. Complements the WER registry setting.'
        Fix = 'Tier 4 - WerSvc service -> Disabled'
    }
)

# ----------------------------------------------------------------------------- #
#  Console output (names chosen to avoid colliding with built-in cmdlets).
# ----------------------------------------------------------------------------- #
function Out-Step { param([string]$m) Write-Host ''; Write-Host ('=== {0} ===' -f $m) -ForegroundColor Cyan }
function Out-Ok   { param([string]$m) Write-Host ('  [OK]   {0}' -f $m) -ForegroundColor Green }
function Out-Skip { param([string]$m) Write-Host ('  [SKIP] {0}' -f $m) -ForegroundColor DarkYellow }
function Out-Info { param([string]$m) Write-Host ('  {0}' -f $m) -ForegroundColor Gray }
function Out-Warn { param([string]$m) Write-Host ('  [!]    {0}' -f $m) -ForegroundColor Yellow }
function Out-Err  { param([string]$m) Write-Host ('  [ERR]  {0}' -f $m) -ForegroundColor Red }

# ----------------------------------------------------------------------------- #
#  Helpers
# ----------------------------------------------------------------------------- #

# Detect administrator privileges.
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# Robust registry value read (handles missing key/value).
function Get-RegValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path $Path)) {
        return @{ KeyExists = $false; PropExists = $false; Value = $null }
    }
    try {
        $key = Get-Item -Path $Path -ErrorAction Stop
    } catch {
        return @{ KeyExists = $false; PropExists = $false; Value = $null }
    }
    if ($null -eq $key -or ($key.GetValueNames() -notcontains $Name)) {
        return @{ KeyExists = $true; PropExists = $false; Value = $null }
    }
    return @{ KeyExists = $true; PropExists = $true; Value = $key.GetValue($Name) }
}

# Set a registry value (with backup of the previous state).
function Set-RegValue {
    param(
        [string]$Path, [string]$Name, $Value, [string]$Type = 'DWord',
        [switch]$DryRun, [switch]$NoBackup
    )
    $cur = Get-RegValue -Path $Path -Name $Name

    # Already at target -> nothing to do.
    if ($cur.PropExists -and ($null -ne $cur.Value) -and ($cur.Value -eq $Value)) {
        Out-Skip ('already at target: {0}\{1}' -f $Path, $Name)
        $Script:Stats.Skipped += 1
        return
    }

    if ($DryRun) {
        if (-not $cur.KeyExists) {
            Out-Info ('PREVIEW  {0}\{1} = {2}  (key to create)' -f $Path, $Name, $Value)
        } elseif ($cur.PropExists) {
            Out-Info ('PREVIEW  {0}\{1} = {2}  (was: {3})' -f $Path, $Name, $Value, $cur.Value)
        } else {
            Out-Info ('PREVIEW  {0}\{1} = {2}  (was: absent)' -f $Path, $Name, $Value)
        }
        return
    }

    try {
        if (-not $cur.KeyExists) {
            New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
        }
        # New-ItemProperty -Force covers both creation and overwrite, with explicit type.
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null

        if (-not $NoBackup) {
            $Script:BackupRecords += [pscustomobject]@{
                kind        = 'registry'
                path        = $Path
                name        = $Name
                type        = $Type
                keyExisted  = $cur.KeyExists
                propExisted = $cur.PropExists
                oldValue    = $cur.Value
            }
            $Script:Stats.Backup += 1
        }
        Out-Ok ('{0}\{1} = {2}' -f $Path, $Name, $Value)
        $Script:Stats.Applied += 1
    } catch {
        Out-Err ('failed {0}\{1}: {2}' -f $Path, $Name, $_.Exception.Message)
        $Script:Stats.Errors += 1
    }
}

# Change a service start type (skip if missing or already at target).
function Set-ServiceStateSafe {
    param(
        [string]$Name, [string]$StartType,
        [switch]$DryRun, [switch]$NoBackup
    )
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Out-Skip ('service not found: {0}' -f $Name)
        $Script:Stats.Skipped += 1
        return
    }
    if ($svc.StartType -eq $StartType) {
        Out-Skip ('service already {0}: {1}' -f $StartType, $Name)
        $Script:Stats.Skipped += 1
        return
    }

    if ($DryRun) {
        Out-Info ('PREVIEW  service {0}: {1} -> {2}' -f $Name, $svc.StartType, $StartType)
        return
    }

    try {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        Set-Service -Name $Name -StartupType $StartType -ErrorAction Stop
        if (-not $NoBackup) {
            $Script:BackupRecords += [pscustomobject]@{
                kind        = 'service'
                name        = $Name
                oldStartType = $svc.StartType
                oldStatus    = $svc.Status
            }
            $Script:Stats.Backup += 1
        }
        Out-Ok ('service {0} -> {1}' -f $Name, $StartType)
        $Script:Stats.Applied += 1
    } catch {
        Out-Err ('failed service {0}: {1}' -f $Name, $_.Exception.Message)
        $Script:Stats.Errors += 1
    }
}

# Disable a scheduled task (skip if missing or already disabled).
function Set-TaskStateSafe {
    param(
        [string]$TaskPath, [string]$TaskName,
        [switch]$DryRun, [switch]$NoBackup
    )
    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) {
        Out-Skip ('task not found: {0}{1}' -f $TaskPath, $TaskName)
        $Script:Stats.Skipped += 1
        return
    }
    if ($task.State -eq 'Disabled') {
        Out-Skip ('task already disabled: {0}{1}' -f $TaskPath, $TaskName)
        $Script:Stats.Skipped += 1
        return
    }

    if ($DryRun) {
        Out-Info ('PREVIEW  task {0}{1}: {2} -> Disabled' -f $TaskPath, $TaskName, $task.State)
        return
    }

    try {
        Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop | Out-Null
        if (-not $NoBackup) {
            $Script:BackupRecords += [pscustomobject]@{
                kind     = 'task'
                taskPath = $TaskPath
                taskName = $TaskName
                oldState = $task.State
            }
            $Script:Stats.Backup += 1
        }
        Out-Ok ('task {0}{1} -> Disabled' -f $TaskPath, $TaskName)
        $Script:Stats.Applied += 1
    } catch {
        Out-Err ('failed task {0}{1}: {2}' -f $TaskPath, $TaskName, $_.Exception.Message)
        $Script:Stats.Errors += 1
    }
}

# Apply all tiers (data-driven). Table variables are read from script scope.
function Invoke-AllTiers {
    param(
        [switch]$DryRun, [switch]$NoBackup,
        [bool]$IncludeTier1, [bool]$IncludeTier2, [bool]$IncludeTier3, [bool]$IncludeTier4
    )
    if ($IncludeTier1) {
        Out-Step 'Tier 1 - user privacy (HKCU, no admin)'
        foreach ($s in $Script:Tier1Settings) {
            Set-RegValue -Path $s.Path -Name $s.Name -Value $s.Value -DryRun:$DryRun -NoBackup:$NoBackup
        }
    }
    if ($IncludeTier2) {
        Out-Step 'Tier 2 - telemetry policy (HKLM + service, admin)'
        foreach ($s in $Script:Tier2Settings) {
            Set-RegValue -Path $s.Path -Name $s.Name -Value $s.Value -DryRun:$DryRun -NoBackup:$NoBackup
        }
        foreach ($s in $Script:Tier2Services) {
            Set-ServiceStateSafe -Name $s.Name -StartType $s.StartType -DryRun:$DryRun -NoBackup:$NoBackup
        }
    }
    if ($IncludeTier4) {
        Out-Step 'Tier 4 - advanced telemetry hardening (app-safe)'
        foreach ($s in $Script:Tier4Settings) {
            $type = if ($s.Type) { $s.Type } else { 'DWord' }
            Set-RegValue -Path $s.Path -Name $s.Name -Value $s.Value -Type $type -DryRun:$DryRun -NoBackup:$NoBackup
        }
        foreach ($s in $Script:Tier4Services) {
            Set-ServiceStateSafe -Name $s.Name -StartType $s.StartType -DryRun:$DryRun -NoBackup:$NoBackup
        }
        foreach ($t in $Script:Tier4Tasks) {
            Set-TaskStateSafe -TaskPath $t.TaskPath -TaskName $t.TaskName -DryRun:$DryRun -NoBackup:$NoBackup
        }
    }
    if ($IncludeTier3) {
        Out-Step 'Tier 3 - aggressive (-Aggressive) - more invasive'
        foreach ($s in $Script:Tier3Settings) {
            Set-RegValue -Path $s.Path -Name $s.Name -Value $s.Value -DryRun:$DryRun -NoBackup:$NoBackup
        }
        foreach ($s in $Script:Tier3Services) {
            Set-ServiceStateSafe -Name $s.Name -StartType $s.StartType -DryRun:$DryRun -NoBackup:$NoBackup
        }
        foreach ($t in $Script:Tier3Tasks) {
            Set-TaskStateSafe -TaskPath $t.TaskPath -TaskName $t.TaskName -DryRun:$DryRun -NoBackup:$NoBackup
        }
    }
}

# Restore from the JSON backup.
function Invoke-Restore {
    if (-not (Test-Path $Script:BackupFile)) {
        Out-Warn ('no backup found: {0}' -f $Script:BackupFile)
        return
    }
    try {
        $raw = Get-Content -Path $Script:BackupFile -Raw -Encoding UTF8
        $records = $raw | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Out-Err ('backup unreadable: {0}' -f $_.Exception.Message)
        return
    }
    if (-not $records) { Out-Warn 'backup empty.'; return }
    $count = @($records).Count

    if (-not $Yes) {
        $resp = Read-Host ('Restore {0} modification(s)? (Y/n)' -f $count)
        if ($resp -and ($resp -notmatch '^[Yy]')) {
            Out-Info 'Restore cancelled.'
            return
        }
    }

    foreach ($r in $records) {
        switch ($r.kind) {
            'registry' {
                try {
                    if (-not (Test-Path $r.path)) {
                        Out-Skip ('key missing, ignored: {0}' -f $r.path)
                        continue
                    }
                    if ($r.propExisted) {
                        Set-ItemProperty -Path $r.path -Name $r.name -Value $r.oldValue -ErrorAction Stop
                    } else {
                        Remove-ItemProperty -Path $r.path -Name $r.name -ErrorAction SilentlyContinue
                    }
                    Out-Ok ('restored registry: {0}\{1}' -f $r.path, $r.name)
                } catch {
                    Out-Err ('failed restore registry {0}\{1}: {2}' -f $r.path, $r.name, $_.Exception.Message)
                }
            }
            'service' {
                try {
                    Set-Service -Name $r.name -StartupType $r.oldStartType -ErrorAction Stop
                    if ($r.oldStatus -eq 'Running') {
                        Start-Service -Name $r.name -ErrorAction SilentlyContinue
                    }
                    Out-Ok ('restored service {0} -> {1}' -f $r.name, $r.oldStartType)
                } catch {
                    Out-Err ('failed restore service {0}: {1}' -f $r.name, $_.Exception.Message)
                }
            }
            'task' {
                try {
                    if ($r.oldState -ne 'Disabled') {
                        Enable-ScheduledTask -TaskPath $r.taskPath -TaskName $r.taskName -ErrorAction Stop | Out-Null
                    }
                    Out-Ok ('restored task {0}{1}' -f $r.taskPath, $r.taskName)
                } catch {
                    Out-Err ('failed restore task {0}{1}: {2}' -f $r.taskPath, $r.taskName, $_.Exception.Message)
                }
            }
        }
    }
    Out-Info 'Restore complete.'
}

# ----------------------------------------------------------------------------- #
#  Exposure report: read-only collection of the real PC data Microsoft could
#  receive (name, model, serial, UUID, MAC, apps, devices...) and present it to
#  raise awareness. Nothing leaves the machine: this is purely educational.
# ----------------------------------------------------------------------------- #
function Show-ExposureReport {
    Out-Step 'EXPOSURE REPORT - what Microsoft can see of THIS PC'
    Out-Warn 'Educational section. Values below are read locally from this'
    Out-Warn 'machine and that Microsoft telemetry is likely to transmit. They'
    Out-Warn 'stay LOCAL (nothing is sent anywhere).'

    # --- Device identity (Win32_ComputerSystem / Win32_BIOS / baseboard) -------
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
        $board = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
        $cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1

        Write-Host ''
        Write-Host '  [1/8] Device identity' -ForegroundColor Cyan
        if ($cs) {
            Out-Info ('PC name               : {0}' -f $cs.Name)
            Out-Info ('Manufacturer          : {0}' -f $cs.Manufacturer)
            Out-Info ('Model                 : {0}' -f $cs.Model)
            Out-Info ('Domain                : {0}' -f $cs.Domain)
            Out-Info ('Current user          : {0}' -f $cs.UserName)
        }
        if ($bios) {
            Out-Info ('BIOS serial number    : {0}' -f $bios.SerialNumber)
            Out-Info ('BIOS version          : {0}' -f $bios.SMBIOSBIOSVersion)
        }
        if ($board) {
            Out-Info ('Motherboard (product) : {0}' -f $board.Product)
            Out-Info ('Motherboard (serial)  : {0}' -f $board.SerialNumber)
        }
        if ($cpu) {
            Out-Info ('Processor             : {0}' -f $cpu.Name)
        }
    } catch {
        Out-Warn ('identity not read: {0}' -f $_.Exception.Message)
    }

    # --- Hardware UUID (permanent unique identifier) ---------------------------
    try {
        $csProd = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
        if ($csProd) {
            Out-Info ('Hardware UUID         : {0}' -f $csProd.UUID)
        }
    } catch { }

    # --- Microsoft accounts (emails + CID) -- REAL IDENTITY --------------------
    Write-Host ''
    Write-Host '  [2/8] Microsoft accounts (emails) - real identity' -ForegroundColor Cyan
    $msaCount = 0
    try {
        $idBase = 'HKCU:\SOFTWARE\Microsoft\IdentityCRL\UserExtendedProperties'
        if (Test-Path $idBase) {
            Get-ChildItem $idBase -ErrorAction SilentlyContinue | ForEach-Object {
                $email = $_.PSChildName
                $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                $cid = $props.cid
                if ($cid) {
                    Out-Info ('MSA email : {0}   (MS CID : {1})' -f $email, $cid)
                } else {
                    Out-Info ('MSA email : {0}' -f $email)
                }
                $msaCount += 1
            }
        }
        if ($msaCount -eq 0) {
            Out-Info 'No Microsoft account stored in this session.'
        } else {
            Write-Host ('  [!]    {0} Microsoft account(s) identifiable by email.' -f $msaCount) -ForegroundColor Yellow
        }
    } catch {
        Out-Warn 'accounts not read.'
    }

    # --- Unique machine identifiers (MachineGuid, ProductId, AdvertisingID) -----
    Write-Host ''
    Write-Host '  [3/8] Unique machine identifiers (permanent traces)' -ForegroundColor Cyan
    try {
        $crypto = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction SilentlyContinue
        if ($crypto.MachineGuid) { Out-Info ('MachineGuid (Crypto)  : {0}' -f $crypto.MachineGuid) }
    } catch { }
    try {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        if ($cv.ProductId)  { Out-Info ('ProductId            : {0}' -f $cv.ProductId) }
        if ($cv.BuildLabEx) { Out-Info ('BuildLabEx           : {0}' -f $cv.BuildLabEx) }
    } catch { }
    try {
        $adv = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -ErrorAction SilentlyContinue
        if ($adv.Id) {
            Out-Info ('AdvertisingID (GUID) : {0}' -f $adv.Id)
        } else {
            Out-Info 'AdvertisingID         : not set (already disabled -> good)'
        }
    } catch { }
    try {
        $wer = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting' -Name MachineID -ErrorAction SilentlyContinue
        if ($wer.MachineID -and $wer.MachineID -ne '{00000000-0000-0000-0000-000000000000}') {
            Out-Info ('WER MachineID        : {0}' -f $wer.MachineID)
        }
    } catch { }

    # --- IP / network (IPv4, global IPv6, MAC, gateway, DNS) -------------------
    Write-Host ''
    Write-Host '  [4/8] Network - IP, MAC, gateway (network trace)' -ForegroundColor Cyan
    try {
        $netCfg = Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue |
            Where-Object { $_.IPEnabled }
        if ($netCfg) {
            foreach ($n in $netCfg) {
                $ips = @($n.IPAddress | Where-Object { $_ })
                $hasGlobalV6 = $false
                foreach ($ip in $ips) {
                    if ($ip -match ':') {
                        if ($ip -notlike 'fe80:*' -and $ip -notlike 'fc*' -and $ip -notlike 'fd*') { $hasGlobalV6 = $true }
                    }
                }
                Write-Host ''
                Out-Info ('Interface : {0}' -f $n.Description)
                Out-Info ('  IP(s)   : {0}' -f ($ips -join ', '))
                if ($n.MACAddress)           { Out-Info ('  MAC     : {0}' -f $n.MACAddress) }
                if ($n.DefaultIPGateway)     { Out-Info ('  Gateway : {0}' -f ($n.DefaultIPGateway -join ', ')) }
                if ($n.DNSServerSearchOrder) { Out-Info ('  DNS     : {0}' -f ($n.DNSServerSearchOrder -join ', ')) }
                if ($hasGlobalV6) {
                    Write-Host '  [!]    Global IPv6 present: near-permanent network identifier.' -ForegroundColor Yellow
                }
            }
        } else {
            Out-Info 'No active IP interface.'
        }
    } catch {
        Out-Warn 'networks not read.'
    }

    # --- Storage inventory (capacities, models) --------------------------------
    Write-Host ''
    Write-Host '  [5/8] Visible storage (models + serial numbers)' -ForegroundColor Cyan
    try {
        $disks = Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue
        if ($disks) {
            foreach ($d in $disks) {
                $sizeGB = [math]::Round($d.Size / 1GB, 0)
                Out-Info ('{0,-40} {1} GB  (S/N {2})' -f $d.Model, $sizeGB, $d.SerialNumber)
            }
        }
    } catch { }

    # --- Installed applications (inventory reported by AppCompat/census) -------
    Write-Host ''
    Write-Host '  [6/8] Installed software (reported by census if active)' -ForegroundColor Cyan
    $appCount = 0
    try {
        $apps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' `
                                 -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName }
        $appList = $apps | Select-Object -ExpandProperty DisplayName -Unique | Sort-Object
        $appCount = @($appList).Count
        Out-Info ('{0} apps detected by Windows. Examples:' -f $appCount)
        $sample = $appList | Select-Object -First 8
        foreach ($a in $sample) { Out-Info ('  - {0}' -f $a) }
        if ($appCount -gt 8) { Out-Info ('  ... and {0} more.' -f ($appCount - 8)) }
    } catch {
        Out-Warn 'apps not read.'
    }

    # --- Devices (USB, audio, etc.) -------------------------------------------
    Write-Host ''
    Write-Host '  [7/8] Connected devices' -ForegroundColor Cyan
    try {
        $dev = Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -eq 'OK' -and $_.Name }
        $devCount = @($dev).Count
        Out-Info ('{0} devices detected. Examples:' -f $devCount)
        $dev | Select-Object -ExpandProperty Name -Unique | Select-Object -First 6 | ForEach-Object {
            Out-Info ('  - {0}' -f $_)
        }
    } catch {
        Out-Warn 'devices not read.'
    }

    # --- Interpretation / perspective ------------------------------------------
    Write-Host ''
    Write-Host '  [8/8] What this means concretely' -ForegroundColor Cyan
    Out-Info 'If telemetry stays active, Microsoft can obtain a unique and'
    Out-Info 'near-permanent fingerprint of THIS device:'
    Out-Info '  - MSA emails + CID      -> your REAL IDENTITY (name bound to the account).'
    Out-Info '  - MachineGuid/ProductId -> unique IDs tied to the Windows license.'
    Out-Info '  - UUID + BIOS S/N + MAC -> hardware fingerprint that cannot change,'
    Out-Info ('                             even after reinstallation ({0} app(s)).' -f $appCount)
    Out-Info '  - Global IPv6           -> near-permanent network trace across the web.'
    Out-Info '  - Software inventory    -> usage profile (gaming, office, dev, VPN).'
    Out-Info '  - Model/CPU/storage     -> approximate purchasing power.'
    if ($msaCount -gt 0) {
        Write-Host ''
        Write-Host ('  [!]    {0} Microsoft account(s) on this session: your activity is' -f $msaCount) -ForegroundColor Red
        Write-Host '         directly tied to a real identity.' -ForegroundColor Red
    }
    Write-Host ''
    Out-Warn 'This data stays LOCAL: this audit does not send it anywhere.'
    Out-Info 'Run the menu > option 1 (Disable) to cut the reporting channels.'
}

# ----------------------------------------------------------------------------- #
#  Secrets report (awareness): shows IN CLEARTEXT the accounts, tokens, IP,
#  sessions and auth tokens really stored on this machine.
#  Purpose: show concretely what is already there and what Microsoft (or any
#  local malicious software) can read. 100% read-only, nothing is sent.
# ----------------------------------------------------------------------------- #
function Show-SecretsReport {
    Out-Step 'SECRETS REPORT - what is ALREADY stored in cleartext on this PC'
    Write-Host ''
    Out-Warn 'Below are the real accounts, IP, JWT tokens, sessions and credentials'
    Out-Warn 'stored on THIS machine. Nothing leaves the PC: this is a local read'
    Out-Warn 'intended to raise awareness.'

    # --- 1) Microsoft accounts (emails + CID + PUID + auth tokens) -------------
    Write-Host ''
    Write-Host '  [1/7] Microsoft accounts - emails + tokens in cleartext' -ForegroundColor Cyan
    $msaCount = 0
    try {
        $idBase = 'HKCU:\SOFTWARE\Microsoft\IdentityCRL\UserExtendedProperties'
        if (Test-Path $idBase) {
            Get-ChildItem $idBase -ErrorAction SilentlyContinue | ForEach-Object {
                $email = $_.PSChildName
                $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                Write-Host ''
                Write-Host ('  MSA email : {0}' -f $email) -ForegroundColor Yellow
                if ($p.cid)  { Out-Info ('    CID (Microsoft user ID) : {0}' -f $p.cid) }
                if ($p.puid) { Out-Info ('    PUID                    : {0}' -f $p.puid) }
                if ($p.anon) {
                    $extract = $p.anon.ToString()
                    $extract = $extract.Substring(0, [math]::Min(70, $extract.Length)) + '...'
                    Out-Info ('    Token anon (extract)    : {0}' -f $extract)
                }
                if ($p.nap)  {
                    $extract = $p.nap.ToString()
                    $extract = $extract.Substring(0, [math]::Min(70, $extract.Length)) + '...'
                    Out-Info ('    Token nap  (extract)    : {0}' -f $extract)
                }
                $msaCount += 1
            }
        }
        if ($msaCount -eq 0) { Out-Info 'No Microsoft account in this session.' }
    } catch {
        Out-Warn 'accounts not read.'
    }

    # --- 2) Windows license owner ----------------------------------------------
    Write-Host ''
    Write-Host '  [2/7] Windows license owner' -ForegroundColor Cyan
    try {
        $o = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
        if ($o.RegisteredOwner)         { Out-Info ('RegisteredOwner         : {0}' -f $o.RegisteredOwner) }
        if ($o.RegisteredOrganization)  { Out-Info ('RegisteredOrganization  : {0}' -f $o.RegisteredOrganization) }
        if ($o.ProductId)               { Out-Info ('ProductId               : {0}' -f $o.ProductId) }
    } catch { }

    # --- 3) JWT tokens / stored credentials (Xbox, MSA SSO, GitHub, Roblox) -----
    # cmdkey lists TARGETS (not the DPAPI-encrypted secrets), but those targets
    # reveal identity (MSA email), used services and token nature
    # (Xtoken/Ttoken/Dtoken JWT Xbox Live, SSO POP, etc.).
    Write-Host ''
    Write-Host "  [3/7] JWT tokens / sessions stored (Credential Manager)" -ForegroundColor Cyan
    $credStats = @{ Total = 0; Xbox = 0; Msa = 0; GitHub = 0; Roblox = 0; Other = 0 }
    try {
        $raw = & cmdkey /list 2>&1 | Out-String
        # Match targets after the localized "target/Cible" label.
        $targets = [regex]::Matches($raw, '(?:Cible|target)\s*:\s*(.+)') | ForEach-Object {
            $_.Groups[1].Value.Trim()
        } | Where-Object { $_ }
        $credStats.Total = $targets.Count
        $shown = 0
        foreach ($t in $targets) {
            $cat = 'Other'
            if     ($t -like 'XblGrts*' -or $t -like '*XboxLive*') { $cat = 'Xbox';  $credStats.Xbox++ }
            elseif ($t -like 'MicrosoftAccount:target=SSO*')       { $cat = 'MSA';   $credStats.Msa++ }
            elseif ($t -like 'git:*')                              { $cat = 'GitHub'; $credStats.GitHub++ }
            elseif ($t -like '*roblox*' -or $t -like '*Roblox*')   { $cat = 'Roblox'; $credStats.Roblox++ }
            else { $credStats.Other++ }

            # Show the most revealing targets (others are repetitive Xbox JWT).
            $tag = switch ($cat) {
                'Xbox'   { 'Xbox JWT' }
                'MSA'    { 'MSA SSO' }
                'GitHub' { 'Git' }
                'Roblox' { 'Roblox' }
                default  { 'Other' }
            }
            $revelateur = ('MSA','GitHub','Roblox' -contains $cat)
            if ($revelateur -or $shown -lt 5) {
                Out-Info ('  [{0,-8}] {1}' -f $tag, $t)
                $shown++
            }
        }
        Write-Host ''
        Write-Host ('  Summary: {0} token(s)/credential(s) total' -f $credStats.Total) -ForegroundColor Yellow
        Out-Info ('    Xbox Live (JWT) : {0}' -f $credStats.Xbox)
        Out-Info ('    Microsoft SSO   : {0}' -f $credStats.Msa)
        Out-Info ('    GitHub          : {0}' -f $credStats.GitHub)
        Out-Info ('    Roblox          : {0}' -f $credStats.Roblox)
        Out-Info ('    Other           : {0}' -f $credStats.Other)
    } catch {
        Out-Warn 'credentials not read.'
    }

    # --- 4) Real IP (IPv4 + global IPv6) + network identity --------------------
    Write-Host ''
    Write-Host '  [4/7] Real IP (active addresses on this PC right now)' -ForegroundColor Cyan
    try {
        $netCfg = Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue |
            Where-Object { $_.IPEnabled }
        foreach ($n in $netCfg) {
            $phys = ($n.IPAddress | Where-Object { $_ -notlike 'fe80:*' })
            if (-not $phys) { continue }
            Write-Host ''
            Out-Info ('Interface : {0}' -f $n.Description)
            foreach ($ip in $phys) {
                $tag = if ($ip -match ':') { 'IPv6' } else { 'IPv4' }
                Write-Host ('    {0,-5} : {1}' -f $tag, $ip) -ForegroundColor Yellow
            }
            if ($n.MACAddress)       { Out-Info ('    MAC       : {0}' -f $n.MACAddress) }
            if ($n.DefaultIPGateway) { Out-Info ('    Gateway   : {0}' -f ($n.DefaultIPGateway -join ', ')) }
        }
    } catch {
        Out-Warn 'IP not read.'
    }

    # --- 5) Browser history: top visited domains -------------------------------
    Write-Host ''
    Write-Host '  [5/7] Browser history (top domains - Edge/Chrome)' -ForegroundColor Cyan
    foreach ($browser in @(
        @{ Name = 'Edge';   Path = Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data\Default\History' }
        @{ Name = 'Chrome'; Path = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data\Default\History' }
    )) {
        if (-not (Test-Path $browser.Path)) { continue }
        try {
            $bytes = [System.IO.File]::ReadAllBytes($browser.Path)
            $txt = [System.Text.Encoding]::ASCII.GetString($bytes)
            $domains = [regex]::Matches($txt, 'https?://([a-zA-Z0-9.\-]+)') |
                ForEach-Object { $_.Groups[1].Value } |
                Group-Object | Sort-Object Count -Descending | Select-Object -First 10
            Write-Host ''
            Out-Info ('{0} - top visited domains:' -f $browser.Name)
            foreach ($d in $domains) {
                Out-Info ('    {0,5}x  {1}' -f $d.Count, $d.Name)
            }
        } catch {
            Out-Warn ('{0} : history not readable.' -f $browser.Name)
        }
    }

    # --- 6) Saved sessions / passwords (size only, no DPAPI decryption) --------
    # Passwords are DPAPI-encrypted and are not shown in cleartext (that would
    # require explicit user consent and malicious code). We only flag their
    # existence: it is already very revealing.
    Write-Host ''
    Write-Host '  [6/7] Saved passwords / sessions (DPAPI-encrypted)' -ForegroundColor Cyan
    foreach ($b in @(
        @{ Name = 'Edge';   Base = Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data\Default' }
        @{ Name = 'Chrome'; Base = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data\Default' }
    )) {
        $loginData = Join-Path $b.Base 'Login Data'
        $cookies   = Join-Path $b.Base 'Network\Cookies'
        if (-not (Test-Path $b.Base)) { continue }
        Out-Info ('{0} :' -f $b.Name)
        if (Test-Path $loginData) { Out-Info ('    Saved passwords : {0} KB (DPAPI-encrypted)' -f [math]::Round((Get-Item $loginData).Length/1KB, 0)) }
        if (Test-Path $cookies)   { Out-Info ('    Session cookies : {0} KB' -f [math]::Round((Get-Item $cookies).Length/1KB, 0)) }
    }

    # --- 7) Wi-Fi profiles (SSID + WPA keys, cleartext if admin) ---------------
    Write-Host ''
    Write-Host '  [7/7] Wi-Fi profiles (SSID + WPA keys)' -ForegroundColor Cyan
    try {
        $raw = & netsh wlan show profiles 2>&1 | Out-String
        # Match SSIDs after the localized "profile" label.
        $ssids = [regex]::Matches($raw, ':\s*(.+)$') | ForEach-Object { $_.Groups[1].Value.Trim() } |
            Where-Object { $_ -and $_ -notlike '*profil*' -and $_ -notlike '*profile*' }
        if (-not $ssids) {
            Out-Info 'No Wi-Fi profile (desktop / Ethernet only).'
        } else {
            foreach ($s in $ssids) {
                $detail = & netsh wlan show profile name="$s" key=clear 2>&1 | Out-String
                # Auth line (FR/EN) and key line (FR/EN).
                $auth = ([regex]::Match($detail, '(?i)(authentification|authentication)\s*:\s*(.+)')).Groups[2].Value.Trim()
                $key  = ([regex]::Match($detail, '(?i)(contenu de la[\s\S]*?|key content)\s*:\s*(.+)')).Groups[2].Value.Trim()
                Write-Host ''
                Write-Host ('  SSID : {0}' -f $s) -ForegroundColor Yellow
                if ($auth) { Out-Info ('    Auth : {0}' -f $auth) }
                if ($key)  { Write-Host ('    KEY  : {0}' -f $key) -ForegroundColor Yellow }
            }
        }
    } catch {
        Out-Warn 'Wi-Fi profiles not read.'
    }

    # --- Conclusion ------------------------------------------------------------
    Write-Host ''
    Write-Host '  Conclusion: all of the above is already on your disk.' -ForegroundColor Red
    Out-Warn 'Microsoft (like any local software running as you) can read these'
    Out-Warn 'emails, JWT tokens, your IP and your history. Disabling telemetry'
    Out-Warn '(menu > option 1) does not erase this data: it stays tied to your'
    Out-Warn 'Microsoft accounts and your Windows session.'
    Write-Host ''
    Out-Info 'Reminder: this report is 100% local. Nothing was transmitted.'
    Out-Info 'To limit collection: privacy.bat > option 1 (Disable).'
}

# ----------------------------------------------------------------------------- #
#  Educational audit: real machine state + risk explanation. 100% read-only.
# ----------------------------------------------------------------------------- #
function Invoke-Audit {
    # --- Machine context -------------------------------------------------------
    Out-Step 'Machine context'
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($os) {
            Out-Info ('System   : {0}' -f $os.Caption)
            Out-Info ('Build    : {0}' -f $os.BuildNumber)
        }
    } catch { }
    Out-Info ('Admin    : {0}' -f (Test-IsAdmin))
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs) { Out-Info ('Account  : {0}\{1}' -f $cs.Domain, $cs.UserName) }
    } catch { }
    try {
        $msa = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($msa -and $msa.PartOfDomain) {
            Out-Warn 'Machine joined to a domain: telemetry may be driven by enterprise GPO.'
        }
    } catch { }

    # --- Check each collection point -------------------------------------------
    Out-Step 'Analysis: what Microsoft can collect'
    $counts = @{ Safe = 0; AtRisk = 0 }

    foreach ($c in $Script:AuditChecks) {
        $state = $null; $isSafe = $false; $detail = ''

        if ($c.Kind -eq 'service') {
            $svc = Get-Service -Name $c.Target -ErrorAction SilentlyContinue
            if ($svc) {
                $state = $svc.StartType
                $isSafe = ($state -eq $c.SafeValue)
                $detail = ('StartType = {0}' -f $state)
            } else {
                $state = 'absent'
                $isSafe = $true
                $detail = 'service not found on this system'
            }
        } elseif ($c.Kind -eq 'task') {
            $task = Get-ScheduledTask -TaskPath $c.TaskPath -TaskName $c.TaskName -ErrorAction SilentlyContinue
            if ($task) {
                $state = $task.State
                $isSafe = ($state -eq $c.SafeState)
                $detail = ('State = {0}' -f $state)
            } else {
                $state = 'absent'
                $isSafe = $true
                $detail = 'task not found on this system'
            }
        } else {
            $cur = Get-RegValue -Path $c.Path -Name $c.Prop
            if (-not $cur.KeyExists) {
                $state = 'key missing'; $isSafe = $false; $detail = 'key missing (Windows default state)'
            } elseif (-not $cur.PropExists) {
                $state = 'value missing'; $isSafe = $false; $detail = 'value undefined (Windows default state)'
            } else {
                $state = $cur.Value; $isSafe = ($cur.Value -eq $c.SafeValue); $detail = ('value = {0}' -f $cur.Value)
            }
        }

        if ($isSafe) { $counts.Safe += 1 } else { $counts.AtRisk += 1 }

        $icon = if ($isSafe) { '[OK]      ' } else { '[AT RISK] ' }
        Write-Host ''
        Write-Host ('{0} {1}' -f $icon, $c.Name) -ForegroundColor $(if ($isSafe) { 'Green' } else { 'Yellow' })
        Out-Info ('Current state : {0}' -f $detail)
        Out-Info ('Risk          : {0}' -f $c.Risk)
        Out-Info ('Microsoft may receive: {0}' -f $c.Exposes)
        if (-not $isSafe) { Out-Info ('Fix           : {0}' -f $c.Fix) }
    }

    # --- Summary ---------------------------------------------------------------
    Out-Step 'Summary'
    $total = $counts.Safe + $counts.AtRisk
    Out-Info ('Secured points : {0}/{1}' -f $counts.Safe, $total)
    Out-Info ('At-risk points  : {0}/{1}' -f $counts.AtRisk, $total)
    Write-Host ''
    if ($counts.AtRisk -eq 0) {
        Out-Ok 'No active collection point. Machine already well locked.'
    } elseif ($counts.AtRisk -le 3) {
        Out-Warn ('{0} point(s) expose data to Microsoft. Fixable via the menu.' -f $counts.AtRisk)
    } else {
        Write-Host ('  [!]    {0} points expose data: extended telemetry active.' -f $counts.AtRisk) -ForegroundColor Red
    }
    Out-Info 'Audit is 100% read-only: nothing was modified.'

    # Detailed exposure report (real PC info).
    Show-ExposureReport

    # Secrets report (awareness): accounts, tokens, IP in cleartext.
    Show-SecretsReport

    Out-Info 'For action: privacy.bat > option 1 (Disable). To revert: option 3 (Restore).'
}

# ----------------------------------------------------------------------------- #
#  Main program
# ----------------------------------------------------------------------------- #
$DryRun      = $Preview -or $WhatIfPreference
$Interactive = (-not $DryRun) -and (-not $Apply) -and (-not $Yes)
$IsAdmin     = Test-IsAdmin
$WantTier2   = $true
$WantTier3   = [bool]$Aggressive
$WantTier4   = $true   # Advanced telemetry hardening: zero impact on apps.

# Header
Out-Step 'Disable-WinTelemetry - Windows 11 Home'
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os) { Out-Info ('System   : {0} (build {1})' -f $os.Caption, $os.BuildNumber) }
} catch { }
Out-Info ('PowerShell: {0}' -f $PSVersionTable.PSVersion.ToString())
Out-Info ('Admin     : {0}' -f $IsAdmin)
$modeLabel = if ($Restore) { 'RESTORE' } elseif ($Audit) { 'AUDIT (read-only)' } elseif ($DryRun) { 'PREVIEW (read-only)' } else { 'APPLY' }
Out-Info ('Mode      : {0}' -f $modeLabel)
if ($WantTier3) { Out-Warn 'Tier 3 enabled (-Aggressive): more invasive changes.' }

# Safety reminder.
Out-Info 'Guarantees: no hosts, no UWP app removal, no core service disabled.'

# --- Restore ---
if ($Restore) {
    Invoke-Restore
    return
}

# --- Audit (read-only) ---
if ($Audit) {
    Invoke-Audit
    return
}

# --- Admin elevation for Tier 2/3/4 (except preview) ---
if ((-not $DryRun) -and ($WantTier2 -or $WantTier3 -or $WantTier4) -and (-not $IsAdmin)) {
    $elevate = $false
    if ($Yes) {
        $elevate = $true
    } else {
        $resp = Read-Host 'Tier 2/3/4 requires admin rights. Relaunch elevated? (Y/n)'
        if ($resp -and ($resp -match '^[Yy]')) { $elevate = $true }
    }
    if ($elevate) {
        try {
            $proc = (Get-Process -Id $PID).Path
            $relaunchArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Yes')
            if ($Apply)      { $relaunchArgs += '-Apply' }
            if ($Aggressive) { $relaunchArgs += '-Aggressive' }
            if ($NoBackup)   { $relaunchArgs += '-NoBackup' }
            Start-Process -FilePath $proc -Verb RunAs -ArgumentList $relaunchArgs -ErrorAction Stop | Out-Null
            Out-Info 'Relaunching elevated (new window). Closing this one.'
        } catch {
            Out-Warn ('elevation declined/failed: {0}' -f $_.Exception.Message)
            Out-Warn 'Running Tier 1 only.'
            $WantTier2 = $false; $WantTier3 = $false; $WantTier4 = $false
        }
        return
    } else {
        Out-Warn 'Running Tier 1 only (no admin).'
        $WantTier2 = $false; $WantTier3 = $false; $WantTier4 = $false
    }
}

# --- Interactive mode: preview then confirmation ---
if ($Interactive) {
    Out-Step 'PREVIEW of changes (nothing is modified)'
    Invoke-AllTiers -DryRun -NoBackup:$NoBackup -IncludeTier1 $true -IncludeTier2 $WantTier2 -IncludeTier3 $WantTier3 -IncludeTier4 $WantTier4

    Out-Step 'Confirmation'
    $resp = Read-Host 'Apply these changes? (Y to apply, anything else to cancel)'
    if ($resp -notmatch '^[Yy]') {
        Out-Info 'Cancelled. No modification applied.'
        return
    }
    $DryRun = $false
    # Reset counters for the real pass.
    $Script:Stats = @{ Applied = 0; Skipped = 0; Errors = 0; Backup = 0 }
    $Script:BackupRecords = @()
    Out-Step 'Applying'
}

# --- Real pass (or preview only) ---
Invoke-AllTiers -DryRun:$DryRun -NoBackup:$NoBackup -IncludeTier1 $true -IncludeTier2 $WantTier2 -IncludeTier3 $WantTier3 -IncludeTier4 $WantTier4

# --- Backup ---
if ((-not $DryRun) -and (-not $NoBackup) -and ($Script:BackupRecords.Count -gt 0)) {
    if (-not (Test-Path $Script:BackupDir)) {
        New-Item -Path $Script:BackupDir -ItemType Directory -Force | Out-Null
    }
    try {
        $Script:BackupRecords | ConvertTo-Json -Depth 5 | Set-Content -Path $Script:BackupFile -Encoding UTF8 -ErrorAction Stop
    } catch {
        Out-Warn ('could not write backup: {0}' -f $_.Exception.Message)
    }
}

# --- Summary ---
Out-Step 'Summary'
Out-Info ('Modifications applied : {0}' -f $Script:Stats.Applied)
Out-Info ('Already at target (skip): {0}' -f $Script:Stats.Skipped)
Out-Info ('Errors                 : {0}' -f $Script:Stats.Errors)
if ($Script:Stats.Errors -gt 0) {
    Out-Warn 'Errors above are usually registry keys owned by TrustedInstaller (access denied even as admin). No action needed.'
}
if ((-not $DryRun) -and (-not $NoBackup) -and (Test-Path $Script:BackupFile)) {
    Out-Info ('Backup                  : {0}' -f $Script:BackupFile)
    Out-Info 'Restore                 : .\Disable-WinTelemetry.ps1 -Restore'
}
Out-Info 'Note: some changes (services) may require a reboot for full effect.'
