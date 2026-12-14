<#
.SYNOPSIS
    Secure Boot Readiness Checker for Microsoft Secure Boot 2023 readiness assessment.

.DESCRIPTION
    Audits Secure Boot configuration and distinct Microsoft 2023 certificates,
    certificate inventories, BitLocker status and firmware mode.

    Supports console reporting, JSON export, CSV export, HTML reporting,
    and automation scenarios through exit codes.

.EXAMPLE
    .\SecureBootReadinessChecker.ps1

    Runs a standard readiness assessment.

.EXAMPLE
    .\SecureBootReadinessChecker.ps1 -Detailed

    Displays additional Secure Boot certificate information.

.EXAMPLE
    .\SecureBootReadinessChecker.ps1 -ExportHtml -OpenReport

    Generates and opens an HTML report.

.EXAMPLE
    .\SecureBootReadinessChecker.ps1 -ExportJson -ExportCsv

    Exports audit results to JSON and CSV.

.EXAMPLE
    .\SecureBootReadinessChecker.ps1 -Quiet

    Returns a compact output suitable for automation tools
    such as Microsoft Intune or Configuration Manager.

.NOTES
    This tool is audit-only and does not modify Secure Boot,
    firmware, BitLocker, or operating system settings.

.VERSION
    2.1.0

.AUTHOR
    Lijane Consulting

.LINK
    https://lijaneconsulting.com
#>

[CmdletBinding()]
param(
    [switch]$Detailed,
    [switch]$RequireThirdPartyCA,
    [switch]$RequireOptionRomCA,
    [switch]$ExportJson,
    [switch]$ExportCsv,
    [switch]$ExportHtml,
    [switch]$OpenReport,
    [switch]$Quiet,
    [string]$OutputPath = $PSScriptRoot
)

#region Functions

# Read-only EFI_SIGNATURE_LIST parsing. Compatible with Windows PowerShell 5.1.
function ConvertFrom-EfiSignatureList {
    param([AllowNull()][AllowEmptyCollection()][byte[]]$Bytes)

    $certificates = @()
    $unknownTypes = @()
    $entries = 0
    $offset = 0L
    try {
        while ($offset -lt $Bytes.Length) {
            if (($Bytes.Length - $offset) -lt 28) { throw 'Truncated EFI signature list header.' }
            $typeBytes = New-Object byte[] 16
            [Array]::Copy($Bytes, $offset, $typeBytes, 0, 16)
            $type = (New-Object Guid (,$typeBytes)).ToString()
            $size = [long][BitConverter]::ToUInt32($Bytes, [int]$offset + 16)
            $header = [long][BitConverter]::ToUInt32($Bytes, [int]$offset + 20)
            $signature = [long][BitConverter]::ToUInt32($Bytes, [int]$offset + 24)
            if ($size -lt 28 -or $size -gt ($Bytes.Length - $offset) -or
                $header -gt ($size - 28) -or $signature -le 16 -or
                (($size - 28 - $header) % $signature) -ne 0) {
                throw 'Invalid EFI signature list bounds or entry size.'
            }
            $start = $offset + 28 + $header
            for ($position = $start; $position -lt ($offset + $size); $position += $signature) {
                $entries++
                if ($type -eq 'a5c059a1-94e4-4aa7-87b5-ab155c2bf072') {
                    $der = New-Object byte[] ($signature - 16)
                    [Array]::Copy($Bytes, $position + 16, $der, 0, $der.Length)
                    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$der)
                    try {
                        # Reject trailing data accepted by some X509 implementations.
                        if ($cert.RawData.Length -ne $der.Length) { throw 'Trailing certificate data.' }
                        $certificates += [pscustomobject]@{
                            Subject = $cert.Subject
                            Thumbprint = $cert.Thumbprint
                        }
                    }
                    finally { $cert.Dispose() }
                }
                elseif ($type -eq 'c1c41626-504c-4092-aca9-41f936934328') {
                    if ($signature -ne 48) { throw 'Invalid SHA256 signature size.' }
                }
                else { $unknownTypes += $type }
            }
            $offset += $size
        }
        [pscustomobject]@{ State = 'Parsed'; Certificates = $certificates; EntryCount = $entries
            UnknownTypes = @($unknownTypes | Select-Object -Unique); Error = $null }
    }
    catch {
        [pscustomobject]@{ State = 'Invalid'; Certificates = @(); EntryCount = 0
            UnknownTypes = @(); Error = $_.Exception.Message }
    }
}

function Get-SecureBootVariableEvidence {
    param([string]$Name)
    try {
        $variable = Get-SecureBootUEFI -Name $Name -ErrorAction Stop
        if ($null -eq $variable.Bytes) { throw 'Firmware returned no byte array.' }
        $parsed = ConvertFrom-EfiSignatureList -Bytes $variable.Bytes
        [pscustomobject]@{ Name = $Name; State = $parsed.State; Certificates = $parsed.Certificates
            EntryCount = $parsed.EntryCount; UnknownTypes = $parsed.UnknownTypes
            ByteCount = $variable.Bytes.Length; Error = $parsed.Error }
    }
    catch {
        [pscustomobject]@{ Name = $Name; State = 'Unreadable'; Certificates = @()
            EntryCount = 0; UnknownTypes = @(); ByteCount = $null; Error = $_.Exception.Message }
    }
}

function Get-CertificatePresence {
    param($Evidence, [string]$Thumbprint)
    if ($Evidence.State -ne 'Parsed') { return 'Unknown' }
    if (@($Evidence.Certificates | Where-Object { $_.Thumbprint -eq $Thumbprint }).Count -gt 0) {
        return 'Present'
    }
    # RSA keys or unrecognised formats cannot be ruled out as equivalent trust anchors.
    if (@($Evidence.UnknownTypes).Count -gt 0) { return 'Unknown' }
    return 'Absent'
}

function Convert-PresenceToNullableBoolean {
    param([string]$State)
    switch ($State) {
        'Present' { return $true }
        'Absent' { return $false }
        default { return $null }
    }
}

function Get-CertificateAssessment {
    param($KEK, $DB, [bool]$RequireThirdPartyCA, [bool]$RequireOptionRomCA)
    # Microsoft-published certificate thumbprints identify the DER certificate,
    # never its issuer, ASCII substrings or a certificate with a copied CN.
    $states = [ordered]@{
        KEK2023 = Get-CertificatePresence $KEK '459AB6FB5E284D272D5E3E6ABC8ED663829D632B'
        WindowsUEFICA2023 = Get-CertificatePresence $DB '45A0FA32604773C82433C3B7D59E7466B3AC0C67'
        MicrosoftUEFICA2023 = Get-CertificatePresence $DB 'B5EEB4A6706048073F0ED296E7F580A790B59EAA'
        OptionRomUEFICA2023 = Get-CertificatePresence $DB '3FB39E2B8BD183BF9E4594E72183CA60AFCD4277'
    }
    $required = @('KEK2023', 'WindowsUEFICA2023')
    if ($RequireThirdPartyCA) { $required += 'MicrosoftUEFICA2023' }
    if ($RequireOptionRomCA) { $required += 'OptionRomUEFICA2023' }
    $missing = @($required | Where-Object { $states[$_] -eq 'Absent' })
    $unknown = @($required | Where-Object { $states[$_] -eq 'Unknown' })
    $status = if ($missing.Count) { 'ACTION REQUIRED' } elseif ($unknown.Count) { 'UNKNOWN' } else { 'READY' }
    [pscustomobject]@{ States = $states; Required = $required; Missing = $missing; Unknown = $unknown; Status = $status }
}


function Get-AvailableUpdatesValue {
    $RegPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot"
    $Name = "AvailableUpdates"

    try {
        $Value = Get-ItemPropertyValue -Path $RegPath -Name $Name -ErrorAction Stop
        return ('0x{0:X}' -f $Value)
    }
    catch {
        return "Not configured"
    }
}

function Get-BitLockerStatus {
    try {
        $SystemDrive = $env:SystemDrive
        $Volume = Get-BitLockerVolume -MountPoint $SystemDrive -ErrorAction Stop

        return [PSCustomObject]@{
            ProtectionStatus = $Volume.ProtectionStatus.ToString()
            VolumeStatus     = $Volume.VolumeStatus.ToString()
            EncryptionMethod = $Volume.EncryptionMethod.ToString()
        }
    }
    catch {
        return [PSCustomObject]@{
            ProtectionStatus = "Unknown"
            VolumeStatus     = "Unknown"
            EncryptionMethod = "Unknown"
        }
    }
}

function Get-ExitCode {
    param([string]$Status)

    switch ($Status) {
        "READY" { return 0 }
        "READY WITH WARNING" { return 1 }
        "ACTION REQUIRED" { return 2 }
        "UNSUPPORTED" { return 3 }
        "UNKNOWN" { return 9 }
        default { return 9 }
    }
}

function Ensure-OutputPath {
    param([string]$Path)

    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -ItemType Directory -Force | Out-Null
    }
}

function Convert-ArrayToDisplayString {
    param([string[]]$Values)

    if (-not $Values -or $Values.Count -eq 0) {
        return "Not detected"
    }

    return ($Values -join " | ")
}

function Write-ConsoleReport {
    param(
        [object]$Result,
        [switch]$Detailed
    )

    Write-Host ""
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host " Secure Boot Readiness Checker v2.1.0" -ForegroundColor Cyan
    Write-Host " Lijane Consulting" -ForegroundColor Cyan
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host ""

    Write-Host "Computer Name : $($Result.ComputerName)"
    Write-Host "Manufacturer  : $($Result.Manufacturer)"
    Write-Host "Model         : $($Result.Model)"
    Write-Host "BIOS Version  : $($Result.BIOSVersion)"
    Write-Host "BIOS Date     : $($Result.BIOSDate)"
    Write-Host "OS Version    : $($Result.OSVersion)"
    Write-Host "OS Build      : $($Result.OSBuild)"
    Write-Host ""

    Write-Host "Firmware Mode : $($Result.FirmwareMode)"
    Write-Host "Secure Boot   : $($Result.SecureBootEnabled)"
    Write-Host "KEK 2023      : $($Result.KEK2023State)"
    Write-Host "Windows CA 2023   : $($Result.WindowsUEFICA2023State)"
    Write-Host "Third-party CA    : $($Result.MicrosoftUEFICA2023State) (Required: $($Result.RequireThirdPartyCA))"
    Write-Host "Option ROM CA     : $($Result.OptionRomUEFICA2023State) (Required: $($Result.RequireOptionRomCA))"
    Write-Host "DBX Present   : $($Result.DBXPresent)"
    Write-Host ""

    Write-Host "AvailableUpdates : $($Result.AvailableUpdates)"
    Write-Host "BitLocker         : $($Result.BitLockerProtectionStatus)"
    Write-Host ""

    Write-Host "Status        : $($Result.Status)"
    Write-Host "Score         : $($Result.Score) / 100"
    Write-Host ""

    Write-Host "Recommendation:"
    Write-Host "$($Result.Recommendation)"
    Write-Host ""

    if ($Detailed) {
        Write-Host "Detailed Information"
        Write-Host "--------------------"
        Write-Host "OEM Platform Key : $($Result.OEMPlatformKey)"
        Write-Host "OEM KEK          : $($Result.OEMKeyExchangeKey)"
        Write-Host "Detected KEK     : $($Result.AllDetectedKEK)"
        Write-Host "Detected DB      : $($Result.AllDetectedDB)"
        Write-Host "DBX Bytes Count  : $($Result.DBXBytesCount)"
        Write-Host "Last Error       : $($Result.LastError)"
        Write-Host ""
    }

    Write-Host "=================================================="
}

function Export-JsonReport {
    param($Result, [string]$OutputPath)

    Ensure-OutputPath -Path $OutputPath

    $Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $JsonFile = Join-Path $OutputPath "SecureBootReadiness_$($Result.ComputerName)_$Timestamp.json"

    $Result | ConvertTo-Json -Depth 6 | Out-File -FilePath $JsonFile -Encoding UTF8

    return $JsonFile
}

function Export-CsvReport {
    param($Result, [string]$OutputPath)

    Ensure-OutputPath -Path $OutputPath

    $Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $CsvFile = Join-Path $OutputPath "SecureBootReadiness_$($Result.ComputerName)_$Timestamp.csv"

    $Result | Export-Csv -Path $CsvFile -NoTypeInformation -Encoding UTF8

    return $CsvFile
}

function Export-HtmlReport {
    param($Result, [string]$OutputPath)

    Ensure-OutputPath -Path $OutputPath

    $Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $HtmlFile = Join-Path $OutputPath "SecureBootReadiness_$($Result.ComputerName)_$Timestamp.html"

    $StatusClass = switch ($Result.Status) {
        "READY" { "ready" }
        "READY WITH WARNING" { "warning" }
        "ACTION REQUIRED" { "action" }
        "UNSUPPORTED" { "unsupported" }
        default { "unknown" }
    }

    $SafeResult = [ordered]@{}
    foreach ($Property in $Result.PSObject.Properties) {
        $SafeResult[$Property.Name] = [System.Net.WebUtility]::HtmlEncode([string]$Property.Value)
    }
    $Result = [pscustomobject]$SafeResult
    $HtmlContent = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Secure Boot Readiness Report</title>
<style>
body { font-family: Segoe UI, Arial; background:#f4f6f8; color:#1f2937; margin:0; }
.header { background:#0f172a; color:white; padding:26px 40px; }
.header h1 { margin:0; font-size:26px; }
.header p { margin:6px 0 0 0; color:#cbd5e1; }
.container { padding:30px 40px; max-width:1100px; }
.card { background:white; border-radius:12px; padding:22px; margin-bottom:20px; box-shadow:0 2px 8px rgba(0,0,0,0.08); }
.status { font-size:28px; font-weight:700; padding:14px 18px; border-radius:8px; display:inline-block; }
.ready { background:#dcfce7; color:#166534; }
.warning { background:#fef9c3; color:#854d0e; }
.action { background:#fee2e2; color:#991b1b; }
.unsupported { background:#e5e7eb; color:#374151; }
.unknown { background:#e0e7ff; color:#3730a3; }
.score { font-size:44px; font-weight:700; margin-top:12px; }
.grid { display:grid; grid-template-columns: 280px 1fr; row-gap:10px; }
.label { font-weight:600; color:#475569; }
.footer { color:#64748b; font-size:12px; margin-top:30px; }
</style>
</head>
<body>

<div class="header">
  <h1>Secure Boot Readiness Checker</h1>
  <p>Lijane Consulting - Digital Workplace & Endpoint Security</p>
</div>

<div class="container">

  <div class="card">
    <div class="status $StatusClass">$($Result.Status)</div>
    <div class="score">$($Result.Score) / 100</div>
    <p>$($Result.Recommendation)</p>
  </div>

  <div class="card">
    <h2>Device Information</h2>
    <div class="grid">
      <div class="label">Computer Name</div><div>$($Result.ComputerName)</div>
      <div class="label">Manufacturer</div><div>$($Result.Manufacturer)</div>
      <div class="label">Model</div><div>$($Result.Model)</div>
      <div class="label">BIOS Version</div><div>$($Result.BIOSVersion)</div>
      <div class="label">BIOS Date</div><div>$($Result.BIOSDate)</div>
      <div class="label">OS Version</div><div>$($Result.OSVersion)</div>
      <div class="label">OS Build</div><div>$($Result.OSBuild)</div>
    </div>
  </div>

  <div class="card">
    <h2>Secure Boot Checks</h2>
    <div class="grid">
      <div class="label">Firmware Mode</div><div>$($Result.FirmwareMode)</div>
      <div class="label">Secure Boot Enabled</div><div>$($Result.SecureBootEnabled)</div>
      <div class="label">KEK 2023</div><div>$($Result.KEK2023State)</div>
      <div class="label">Windows UEFI CA 2023</div><div>$($Result.WindowsUEFICA2023State)</div>
      <div class="label">Microsoft UEFI CA 2023</div><div>$($Result.MicrosoftUEFICA2023State) (Required: $($Result.RequireThirdPartyCA))</div>
      <div class="label">Option ROM UEFI CA 2023</div><div>$($Result.OptionRomUEFICA2023State) (Required: $($Result.RequireOptionRomCA))</div>
      <div class="label">DBX currency</div><div>$($Result.DBXCurrency)</div>
      <div class="label">DBX Present</div><div>$($Result.DBXPresent)</div>
      <div class="label">AvailableUpdates</div><div>$($Result.AvailableUpdates)</div>
      <div class="label">BitLocker</div><div>$($Result.BitLockerProtectionStatus)</div>
    </div>
  </div>

  <div class="card">
    <h2>Certificates</h2>
    <div class="grid">
      <div class="label">OEM Platform Key</div><div>$($Result.OEMPlatformKey)</div>
      <div class="label">OEM KEK</div><div>$($Result.OEMKeyExchangeKey)</div>
      <div class="label">Detected KEK Entries</div><div>$($Result.AllDetectedKEK)</div>
      <div class="label">Detected DB Entries</div><div>$($Result.AllDetectedDB)</div>
      <div class="label">DBX Bytes Count</div><div>$($Result.DBXBytesCount)</div>
      <div class="label">Last Error</div><div>$($Result.LastError)</div>
    </div>
  </div>

  <div class="footer">
    Report generated on $(Get-Date -Format "yyyy-MM-dd HH:mm:ss") by Lijane Consulting.
  </div>

</div>
</body>
</html>
"@

    $HtmlContent | Out-File -FilePath $HtmlFile -Encoding UTF8
    return $HtmlFile
}

#endregion

#region Data Collection

$ComputerSystem = Get-CimInstance Win32_ComputerSystem
$BIOS = Get-CimInstance Win32_BIOS
$OS = Get-CimInstance Win32_OperatingSystem

$Manufacturer = $ComputerSystem.Manufacturer
$Model = $ComputerSystem.Model
$BIOSVersion = $BIOS.SMBIOSBIOSVersion
$BIOSDate = $BIOS.ReleaseDate
$OSVersion = $OS.Version
$OSBuild = $OS.BuildNumber

#endregion

#region Secure Boot Checks

# A cmdlet failure does not prove Legacy BIOS (access denied is common).
$IsUEFI = $null
$FirmwareMode = "Unknown"
$SecureBootEnabled = $null
$UnsupportedReason = $null
try {
    $SecureBootEnabled = Confirm-SecureBootUEFI -ErrorAction Stop
    $IsUEFI = $true
    $FirmwareMode = "UEFI"
}
catch { $UnsupportedReason = $_.Exception.Message }

# Read each variable independently; a PK or DBX failure must not discard DB evidence.
$Evidence = @{}
foreach ($Name in @('PK', 'KEK', 'db', 'dbx')) {
    $Evidence[$Name] = Get-SecureBootVariableEvidence -Name $Name
}
$Assessment = Get-CertificateAssessment -KEK $Evidence.KEK -DB $Evidence.db `
    -RequireThirdPartyCA:$RequireThirdPartyCA -RequireOptionRomCA:$RequireOptionRomCA
$HasKEK2023 = Convert-PresenceToNullableBoolean $Assessment.States.KEK2023
# Backward-compatible field now means Windows UEFI CA 2023 ONLY.
$HasDB2023 = Convert-PresenceToNullableBoolean $Assessment.States.WindowsUEFICA2023
$HasDBX = if ($Evidence.dbx.State -eq 'Parsed') { $Evidence.dbx.EntryCount -gt 0 } else { $null }
$DBXBytesCount = $Evidence.dbx.ByteCount
$DetectedKEK2023 = if ($HasKEK2023) { 'Microsoft Corporation KEK 2K CA 2023' } else { $null }
$DetectedDB2023 = if ($HasDB2023) { 'Windows UEFI CA 2023' } else { $null }
$AllDetectedKEK = @($Evidence.KEK.Certificates | ForEach-Object { $_.Subject })
$AllDetectedDB = @($Evidence.db.Certificates | ForEach-Object { $_.Subject })
# Inventory only: OEM ownership is not inferred from a substring.
$OEMPlatformKey = (@($Evidence.PK.Certificates | ForEach-Object { $_.Subject }) -join ' | ')
$OEMKeyExchangeKey = 'Not assessed; see KEK certificate inventory'
$Errors = @()
if ($UnsupportedReason) { $Errors += "SecureBoot: $UnsupportedReason" }
foreach ($Name in @('PK', 'KEK', 'db', 'dbx')) {
    if ($Evidence[$Name].Error) { $Errors += "${Name}: $($Evidence[$Name].Error)" }
}
$UnsupportedReason = $Errors -join ' | '

#endregion

#region Additional Checks

$AvailableUpdates = Get-AvailableUpdatesValue
$BitLocker = Get-BitLockerStatus

#endregion

#region Scoring

# The score is descriptive. Mandatory evidence gates the status independently.
$Score = 0
if ($IsUEFI) { $Score += 20 }
if ($SecureBootEnabled) { $Score += 20 }
if ($HasKEK2023) { $Score += 20 }
if ($HasDB2023) { $Score += 20 }
if ($HasDBX) { $Score += 20 }
$Status = $Assessment.Status
if ($SecureBootEnabled -eq $false) { $Status = 'ACTION REQUIRED' }
elseif ($null -eq $SecureBootEnabled -and $Status -ne 'ACTION REQUIRED') { $Status = 'UNKNOWN' }
if ($Status -eq 'READY' -and $HasDBX -ne $true) { $Status = 'READY WITH WARNING' }
$Recommendation = switch ($Status) {
    'ACTION REQUIRED' { "Review Secure Boot configuration and missing required certificates: $($Assessment.Missing -join ', ')." }
    'UNKNOWN' { "Required checks could not be verified. Review privileges, firmware access and parsing errors. Unknown: $($Assessment.Unknown -join ', ')." }
    default { 'Required certificate presence verified. Boot manager migration and DBX currency are not assessed.' }
}

#endregion

#region Result Object

$Result = [PSCustomObject]@{
    SchemaVersion                = '2.1.0'
    AssessmentScope              = 'Certificate presence; not full transition compliance'
    KEK2023State                 = $Assessment.States.KEK2023
    WindowsUEFICA2023State        = $Assessment.States.WindowsUEFICA2023
    MicrosoftUEFICA2023State      = $Assessment.States.MicrosoftUEFICA2023
    OptionRomUEFICA2023State      = $Assessment.States.OptionRomUEFICA2023
    WindowsUEFICA2023Present      = $HasDB2023
    MicrosoftUEFICA2023Present    = Convert-PresenceToNullableBoolean $Assessment.States.MicrosoftUEFICA2023
    OptionRomUEFICA2023Present    = Convert-PresenceToNullableBoolean $Assessment.States.OptionRomUEFICA2023
    RequireThirdPartyCA           = [bool]$RequireThirdPartyCA
    RequireOptionRomCA            = [bool]$RequireOptionRomCA
    RequiredCertificates         = $Assessment.Required -join ' | '
    MissingCertificates          = $Assessment.Missing -join ' | '
    UnknownCertificates          = $Assessment.Unknown -join ' | '
    PKReadState                  = $Evidence.PK.State
    KEKReadState                 = $Evidence.KEK.State
    DBReadState                  = $Evidence.db.State
    DBXReadState                 = $Evidence.dbx.State
    PKReadError                  = $Evidence.PK.Error
    KEKReadError                 = $Evidence.KEK.Error
    DBReadError                  = $Evidence.db.Error
    DBXReadError                 = $Evidence.dbx.Error
    DBXCurrency                  = 'Not assessed'
    ComputerName                 = $env:COMPUTERNAME
    Manufacturer                 = $Manufacturer
    Model                        = $Model
    BIOSVersion                  = $BIOSVersion
    BIOSDate                     = $BIOSDate
    OSVersion                    = $OSVersion
    OSBuild                      = $OSBuild

    FirmwareMode                 = $FirmwareMode
    IsUEFI                       = $IsUEFI
    SecureBootEnabled            = $SecureBootEnabled
    KEK2023Present               = $HasKEK2023
    DB2023Present                = $HasDB2023
    DBXPresent                   = $HasDBX

    OEMPlatformKey               = $OEMPlatformKey
    OEMKeyExchangeKey            = $OEMKeyExchangeKey
    DetectedKEK2023              = $DetectedKEK2023
    DetectedDB2023               = $DetectedDB2023
    AllDetectedKEK               = if ($Evidence.KEK.State -eq 'Parsed') { Convert-ArrayToDisplayString -Values $AllDetectedKEK } else { 'Not verified' }
    AllDetectedDB                = if ($Evidence.db.State -eq 'Parsed') { Convert-ArrayToDisplayString -Values $AllDetectedDB } else { 'Not verified' }
    DBXBytesCount                = $DBXBytesCount

    AvailableUpdates             = $AvailableUpdates
    BitLockerProtectionStatus    = $BitLocker.ProtectionStatus
    BitLockerVolumeStatus        = $BitLocker.VolumeStatus
    BitLockerEncryptionMethod    = $BitLocker.EncryptionMethod

    Score                        = $Score
    Status                       = $Status
    Recommendation               = $Recommendation
    LastError                    = $UnsupportedReason
    ScanDate                     = (Get-Date).ToString("s")
}

#endregion

#region Output

if (-not $Quiet) {
    Write-ConsoleReport -Result $Result -Detailed:$Detailed
}

if ($ExportJson) {
    $JsonFile = Export-JsonReport -Result $Result -OutputPath $OutputPath

    if (-not $Quiet) {
        Write-Host "JSON Export    : $JsonFile"
    }
}

if ($ExportCsv) {
    $CsvFile = Export-CsvReport -Result $Result -OutputPath $OutputPath

    if (-not $Quiet) {
        Write-Host "CSV Export     : $CsvFile"
    }
}

if ($ExportHtml) {
    $HtmlFile = Export-HtmlReport -Result $Result -OutputPath $OutputPath

    if (-not $Quiet) {
        Write-Host "HTML Export    : $HtmlFile"
    }

    if ($OpenReport -and (Test-Path $HtmlFile)) {
        Start-Process $HtmlFile
    }
}

#endregion

#region Exit

$ExitCode = Get-ExitCode -Status $Result.Status

if ($Quiet) {
    Write-Output "$($Result.Status);Score=$($Result.Score);KEK2023=$($Result.KEK2023Present);DB2023=$($Result.DB2023Present);DBX=$($Result.DBXPresent);WindowsCA=$($Result.WindowsUEFICA2023State);ThirdPartyCA=$($Result.MicrosoftUEFICA2023State);OptionRomCA=$($Result.OptionRomUEFICA2023State)"
    exit $ExitCode
}

exit 0

#endregion
