# No Pester dependency. Synthetic EFI containers with public Microsoft DER fixtures.
$ErrorActionPreference = 'Stop'
$ScriptPath = Join-Path (Split-Path $PSScriptRoot) 'SecureBootReadinessChecker.ps1'
$errors = $null; $tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($fn in $ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]}, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
$script:Count = 0
function Assert-Equal($Actual, $Expected, [string]$Label) {
    if ($Actual -cne $Expected) { throw "${Label}: expected [$Expected], got [$Actual]" }
    $script:Count++
}
function New-List {
    param([byte[]]$Data, [string]$Type = 'a5c059a1-94e4-4aa7-87b5-ab155c2bf072', [byte[]]$Header = @())
    $size = 16 + $Data.Length
    [byte[]]$bytes = ([guid]$Type).ToByteArray() + [BitConverter]::GetBytes([uint32](28 + $Header.Length + $size)) +
        [BitConverter]::GetBytes([uint32]$Header.Length) + [BitConverter]::GetBytes([uint32]$size) + $Header +
        ([guid]'77fa9abd-0359-4d32-bd60-28f4e78f784b').ToByteArray() + $Data
    return ,$bytes
}
function Read-Fixture([string]$Name) { return ,([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot "fixtures/$Name.der"))) }
$k = New-List (Read-Fixture kek2023)
$w = New-List (Read-Fixture windows2023)
$t = New-List (Read-Fixture thirdparty2023)
$o = New-List (Read-Fixture optionrom2023)
$old = New-List (Read-Fixture windows2011)
$kek = ConvertFrom-EfiSignatureList $k
$empty = ConvertFrom-EfiSignatureList ([byte[]]@())
Assert-Equal $kek.State 'Parsed' 'Real KEK parses'
foreach ($case in @(
    @{ Bytes=$w; Windows='Present'; Third='Absent'; Option='Absent' },
    @{ Bytes=$t; Windows='Absent'; Third='Present'; Option='Absent' },
    @{ Bytes=$o; Windows='Absent'; Third='Absent'; Option='Present' },
    @{ Bytes=$old; Windows='Absent'; Third='Absent'; Option='Absent' },
    @{ Bytes=($w+$t+$o); Windows='Present'; Third='Present'; Option='Present' }
)) {
    $a = Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList $case.Bytes) $false $false
    Assert-Equal $a.States.WindowsUEFICA2023 $case.Windows 'Windows CA isolation'
    Assert-Equal $a.States.MicrosoftUEFICA2023 $case.Third 'Third-party CA isolation'
    Assert-Equal $a.States.OptionRomUEFICA2023 $case.Option 'Option ROM CA isolation'
}
Assert-Equal (Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList $t) $false $false).Status 'ACTION REQUIRED' 'Third party alone cannot satisfy Windows'
Assert-Equal (Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList $w) $false $false).Status 'READY' 'Windows baseline'
Assert-Equal (Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList $w) $true $false).Status 'ACTION REQUIRED' 'Third-party context'
Assert-Equal (Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList ($w+$t)) $false $true).Status 'ACTION REQUIRED' 'Option ROM context'
Assert-Equal (Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList ($w+$t+$o)) $true $true).Status 'READY' 'All requested CAs'
Assert-Equal (Get-CertificateAssessment $empty (ConvertFrom-EfiSignatureList $w) $false $false).Status 'ACTION REQUIRED' 'Missing KEK gates status'
Assert-Equal (Get-CertificateAssessment (ConvertFrom-EfiSignatureList $w) $kek $false $false).States.WindowsUEFICA2023 'Absent' 'Correct variable required'
Assert-Equal (Get-CertificateAssessment $kek (ConvertFrom-EfiSignatureList ($w+$w)) $false $false).States.WindowsUEFICA2023 'Present' 'Duplicates'
Assert-Equal (ConvertFrom-EfiSignatureList (New-List (Read-Fixture windows2023) -Header ([byte[]]@(1,2,3)))).State 'Parsed' 'Signature header offset'
# Two equal-length entries in one EFI list.
[byte[]]$multi = $w + $w[28..($w.Length-1)]
[Array]::Copy([BitConverter]::GetBytes([uint32]$multi.Length),0,$multi,16,4)
Assert-Equal (ConvertFrom-EfiSignatureList $multi).Certificates.Count 2 'Multiple signatures per list'
foreach ($bad in @(
    [byte[]]@(1,2,3),
    [Text.Encoding]::ASCII.GetBytes('Windows UEFI CA 2023 Microsoft UEFI CA 2023'),
    (New-List ([Text.Encoding]::ASCII.GetBytes('Windows UEFI CA 2023'))),
    $w[0..($w.Length-2)],
    ($w+[byte[]]@(0)),
    (New-List ((Read-Fixture windows2023)+[byte[]]@(0)))
)) {
    $e = ConvertFrom-EfiSignatureList $bad
    Assert-Equal $e.State 'Invalid' 'Malformed input rejected'
    Assert-Equal (Get-CertificateAssessment $kek $e $false $false).States.WindowsUEFICA2023 'Unknown' 'Malformed is not absent/present'
}
foreach ($field in @(16,20,24)) {
    [byte[]]$bad = $w.Clone()
    [Array]::Copy([BitConverter]::GetBytes([uint32]::MaxValue),0,$bad,$field,4)
    Assert-Equal (ConvertFrom-EfiSignatureList $bad).State 'Invalid' 'Oversized length rejected'
}
[byte[]]$zero = $w.Clone(); [Array]::Clear($zero,24,4)
Assert-Equal (ConvertFrom-EfiSignatureList $zero).State 'Invalid' 'Zero signature length rejected'
$hash = New-List (New-Object byte[] 32) -Type 'c1c41626-504c-4092-aca9-41f936934328'
Assert-Equal (ConvertFrom-EfiSignatureList $hash).EntryCount 1 'Hash DBX parses structurally'
$unknown = ConvertFrom-EfiSignatureList (New-List (New-Object byte[] 256) -Type '3c5766e8-269c-4e34-aa14-ed776e85b3b6')
Assert-Equal (Get-CertificateAssessment $kek $unknown $false $false).States.WindowsUEFICA2023 'Unknown' 'RSA key not misreported absent'
# Copied CN with another key/issuer cannot match a trusted certificate identity.
$rsa = [Security.Cryptography.RSA]::Create(2048)
try {
    $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Windows UEFI CA 2023', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $fake = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
    try {
        $e = ConvertFrom-EfiSignatureList (New-List $fake.RawData)
        Assert-Equal (Get-CertificateAssessment $kek $e $false $false).States.WindowsUEFICA2023 'Absent' 'Copied CN rejected'
    } finally { $fake.Dispose() }
} finally { $rsa.Dispose() }
# Firmware reader failures are independent; do not infer absent from access denied.
$global:TestSecureBootVariables = @{ KEK=$k; db=$w; dbx=$hash }
function Get-SecureBootUEFI {
    param($Name, $ErrorAction)
    if ($Name -eq 'PK') { throw 'Access denied <firmware>' }
    [pscustomobject]@{ Bytes=$global:TestSecureBootVariables[$Name] }
}
Assert-Equal (Get-SecureBootVariableEvidence PK).State 'Unreadable' 'PK failure'
Assert-Equal (Get-SecureBootVariableEvidence db).State 'Parsed' 'DB unaffected by PK failure'
Assert-Equal (Get-CertificateAssessment (Get-SecureBootVariableEvidence KEK) (Get-SecureBootVariableEvidence PK) $false $false).States.WindowsUEFICA2023 'Unknown' 'Unreadable is unknown'
Assert-Equal (Convert-PresenceToNullableBoolean Unknown) $null 'Unknown boolean null'
# Integration: full script with mocked hardware/registry; exports all formats.
function Get-CimInstance { param($ClassName) [pscustomobject]@{Manufacturer='Test';Model='Synthetic';SMBIOSBIOSVersion='1';ReleaseDate='2026-12-14';Version='10.0';BuildNumber='26100'} }
function Confirm-SecureBootUEFI { param($ErrorAction) return $true }
function Get-ItemPropertyValue { param($Path,$Name,$ErrorAction) return 0 }
function Get-BitLockerVolume { param($MountPoint,$ErrorAction) throw 'Not available' }
$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
try {
    & $ScriptPath -Quiet -ExportJson -ExportCsv -ExportHtml -OutputPath $temp | Out-Null
    Assert-Equal $LASTEXITCODE 0 'Baseline exit code'
    $result = Get-Content (Get-ChildItem $temp -Filter '*.json').FullName -Raw | ConvertFrom-Json
    Assert-Equal $result.Status 'READY' 'PK failure does not invalidate DB'
    Assert-Equal $result.DB2023Present $true 'Legacy DB field Windows only'
    Assert-Equal $result.MicrosoftUEFICA2023State 'Absent' 'Export CA states'
    Assert-Equal ((Import-Csv (Get-ChildItem $temp -Filter '*.csv').FullName).WindowsUEFICA2023State) 'Present' 'CSV state'
    $html = Get-Content (Get-ChildItem $temp -Filter '*.html').FullName -Raw
    Assert-Equal ($html.Contains('&lt;firmware&gt;')) $true 'HTML escapes firmware errors'
    $global:TestSecureBootVariables.db=$t
    & $ScriptPath -Quiet | Out-Null
    Assert-Equal $LASTEXITCODE 2 'Third-party only exit code'
    $global:TestSecureBootVariables.db=$null
    & $ScriptPath -Quiet | Out-Null
    Assert-Equal $LASTEXITCODE 9 'Unreadable DB exit code'
    $global:TestSecureBootVariables.db=$w
    & $ScriptPath -Quiet -RequireOptionRomCA | Out-Null
    Assert-Equal $LASTEXITCODE 2 'Context gates full script'
    $global:TestSecureBootVariables.dbx = [byte[]]@(1,2,3)
    & $ScriptPath -Quiet | Out-Null
    Assert-Equal $LASTEXITCODE 1 'Malformed DBX warning, no false compliance'
    $global:TestSecureBootVariables.dbx = $hash
    function Confirm-SecureBootUEFI { param($ErrorAction) return $false }
    & $ScriptPath -Quiet | Out-Null
    Assert-Equal $LASTEXITCODE 2 'Secure Boot disabled gates status'
    function Confirm-SecureBootUEFI { param($ErrorAction) throw 'Access denied' }
    & $ScriptPath -Quiet | Out-Null
    Assert-Equal $LASTEXITCODE 9 'Confirm failure not BIOS unsupported'
} finally { if (Test-Path $temp) { Remove-Item $temp -Recurse -Force } }
"PASS: $script:Count assertions"
