<#
.SYNOPSIS
    Checks whether this PC has the new 2023 Secure Boot certificates (the 2011 ones expired in 2026).

.DESCRIPTION
    Microsoft's original Secure Boot certificates from 2011 expired in 2026 (two in June, the Windows
    Production PCA on 19 October).
    PCs that do not get the 2023 replacements keep starting, but they no longer receive security
    fixes for the Windows boot manager and Secure Boot.

    This script checks the local computer:
      - Firmware type (UEFI / Legacy BIOS), Secure Boot on/off, Setup Mode, keys provisioned
      - "Microsoft Corporation KEK 2K CA 2023" in the KEK
      - "Windows UEFI CA 2023", "Microsoft UEFI CA 2023" and "Microsoft Option ROM UEFI CA 2023" in the DB
      - Windows servicing status of the certificate update (UEFICA2023Status / Error, WindowsUEFICA2023Capable)
        and the latest Secure Boot servicing event (TPM-WMI)
      - TPM, system disk partition style (GPT/MBR), BitLocker on the system drive
      - BIOS vendor, version and date
    It returns one object with a Verdict (READY, PARTIAL, ACTION, SB-OFF, LEGACY, CHECK), a plain-words
    Summary and WhatToDo steps. A short set of properties is shown by default; all of them are there
    (pipe to Format-List * or Export-Csv). UefiRead (OK, NotAdmin, NotUEFI, Failed) and UefiReadError
    tell "certificate missing" apart from "could not be read", e.g. when run under SYSTEM by an RMM tool.
    -Explain prints the result in plain words, -Report saves an HTML report.

    Read-only. Changes nothing in the firmware, Secure Boot variables, registry or Windows.

.PARAMETER Explain
    Also print the result in plain words, with what to do next.

.PARAMETER Report
    Save an HTML report (in the current folder, or in -OutputPath).

.PARAMETER OutputPath
    Folder for the HTML report. Default: the current folder. Giving it turns on -Report.

.PARAMETER Open
    Open the HTML report in the browser when done. Turns on -Report.

.PARAMETER PassThru
    With -Explain, also return the result object (without -Explain it is always returned).

.EXAMPLE
    .\Test-SecureBootCerts.ps1
    Checks this PC (run PowerShell as Administrator) and returns the result object.

.EXAMPLE
    .\Test-SecureBootCerts.ps1 -Explain -Report -Open
    Prints the result in plain words, saves an HTML report in the current folder and opens it.

.EXAMPLE
    (.\Test-SecureBootCerts.ps1).Verdict
    Returns only the verdict word.

.EXAMPLE
    .\Test-SecureBootCerts.ps1 | Select-Object * -ExcludeProperty Notes, WhatToDo | Export-Csv sb.csv -NoTypeInformation
    Saves all fields to a CSV file.

.NOTES
    Free Secure Boot check by Fixmaple - https://fixmaple.com
    MIT License. Works on Windows PowerShell 5.1 and PowerShell 7, on any Windows display language.
    Run as Administrator: the Secure Boot variables, TPM and BitLocker can only be read elevated.
    Certificate names and registry values follow Microsoft KB5062710 (Secure Boot certificate expiration)
    and KB5068202 (registry keys for the certificate update). Always check Microsoft's current guidance
    before changing firmware or Secure Boot settings.
#>
[CmdletBinding()]
param(
    [switch]$Explain,
    [switch]$Report,
    [string]$OutputPath,
    [switch]$Open,
    [switch]$PassThru,
    # Kept so 1.0.x command lines still work: there is no report by default now

    [Parameter(DontShow = $true)][switch]$NoReport
)

$ToolVersion = '1.2.2'
if ($OutputPath -or $Open) { $Report = $true }
if (-not $OutputPath) { $OutputPath = (Get-Location -PSProvider FileSystem).Path }

# Reads a Secure Boot variable. Returns the raw bytes, an empty array when the variable is not
# defined (keys cleared / Setup Mode), or $null when it cannot be read at all (Legacy BIOS, no rights,
# firmware refused). Why a read failed is kept in $script:UefiErrors for the UefiReadError field.
[System.Collections.Generic.List[string]] $script:UefiErrors = @()
function Get-UefiVarBytes([string]$Name) {
    try {
        $var = Get-SecureBootUEFI -Name $Name -ErrorAction Stop
        if ($null -ne $var.Bytes -and $var.Bytes.Length -gt 0) { return , [byte[]]$var.Bytes }  # a single 0 byte (SetupMode off) is falsy in PowerShell
        return , [byte[]]@()
    } catch {
        # 0xC0000100 = STATUS_VARIABLE_NOT_FOUND: the store exists but is empty
        if ($_.Exception.Message -match '0xC0000100') { return , [byte[]]@() }
        if ($Name -in @('KEK', 'db')) { $script:UefiErrors.Add(('{0}: 0x{1:X8} {2}' -f $Name, $_.Exception.HResult, $_.Exception.Message.Trim())) }
        return $null
    }
}
# Certificate names appear as plain ASCII inside the EFI signature lists.
function Test-Contains($Bytes, [string]$Pattern) {
    if ($null -eq $Bytes) { return $null }
    if ($Bytes.Length -eq 0) { return $false }
    return ([System.Text.Encoding]::ASCII.GetString($Bytes) -match [regex]::Escape($Pattern))
}

$elevated = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue

# Secure Boot state. Confirm-SecureBootUEFI throws PlatformNotSupportedException on Legacy BIOS.
$sbEnabled = $null
$legacyByCmdlet = $false
try { $sbEnabled = Confirm-SecureBootUEFI -ErrorAction Stop }
catch {
    $sbEnabled = $null
    if ($_.Exception -is [System.PlatformNotSupportedException] -or $_.Exception.InnerException -is [System.PlatformNotSupportedException]) { $legacyByCmdlet = $true }
}
# Not elevated: the registry still says whether Secure Boot is on
if ($null -eq $sbEnabled -and -not $legacyByCmdlet) {
    $st = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction SilentlyContinue
    if ($st) { $sbEnabled = ($st.UEFISecureBootEnabled -eq 1) }
}

$firmware = $env:firmware_type
if (-not $firmware) { $firmware = if ($legacyByCmdlet) { 'Legacy' } elseif ($null -ne $sbEnabled) { 'UEFI' } else { 'Unknown' } }

$setupMode = $null
$sm = Get-UefiVarBytes 'SetupMode'
if ($null -ne $sm -and $sm.Length -gt 0) { $setupMode = [bool]$sm[0] }

$pkBytes  = Get-UefiVarBytes 'PK'
$kekBytes = Get-UefiVarBytes 'KEK'
$dbBytes  = Get-UefiVarBytes 'db'
# Could the certificate lists be read? Keeps "missing" apart from "could not look" (RMM / SYSTEM runs)
$uefiRead = if ($firmware -eq 'Legacy') { 'NotUEFI' } elseif ($null -ne $kekBytes -and $null -ne $dbBytes) { 'OK' } elseif (-not $elevated) { 'NotAdmin' } else { 'Failed' }
$uefiReadError = if ($uefiRead -eq 'Failed' -and $script:UefiErrors.Count) { $script:UefiErrors -join '; ' } else { $null }
$keysEmpty = ($null -ne $pkBytes -and $pkBytes.Length -eq 0 -and $null -ne $kekBytes -and $kekBytes.Length -eq 0 -and $null -ne $dbBytes -and $dbBytes.Length -eq 0)

$kek2023   = Test-Contains $kekBytes 'Microsoft Corporation KEK 2K CA 2023'   # replaces Microsoft Corporation KEK CA 2011
$db2023    = Test-Contains $dbBytes  'Windows UEFI CA 2023'                   # replaces Microsoft Windows Production PCA 2011
$dbUefi23  = Test-Contains $dbBytes  'Microsoft UEFI CA 2023'                 # replaces Microsoft UEFI CA 2011 (third-party loaders)
$dbOprom23 = Test-Contains $dbBytes  'Microsoft Option ROM UEFI CA 2023'      # replaces Microsoft UEFI CA 2011 (option ROMs)

# Windows servicing status (KB5068202). Present on builds that include the update.
$svcKey = Get-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing' -ErrorAction SilentlyContinue
$servicing = $null; $svcError = $null; $capable = $null
if ($svcKey) {
    $servicing = $svcKey.GetValue('UEFICA2023Status')
    $e = $svcKey.GetValue('UEFICA2023Error')
    if ($null -ne $e -and [int64]$e -ne 0) { $svcError = '0x{0:X}' -f [int64]$e }
    $capable = $svcKey.GetValue('WindowsUEFICA2023Capable')
}
$bootMgr2023 = if ($capable -eq 2) { $true } elseif ($null -ne $capable) { $false } else { $null }

$lastEvent = $null
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-TPM-WMI'; Id = 1032, 1033, 1795, 1796, 1797, 1798, 1799, 1800, 1801, 1802, 1803, 1808 } -MaxEvents 1 -ErrorAction SilentlyContinue
if ($ev) { $lastEvent = '{0} ({1})' -f $ev.Id, $ev.TimeCreated.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }

# TPM and BitLocker need elevation; without it each query waits ~5 s before failing
$tpmPresent = $null; $tpmVersion = $null; $bitlocker = $null
if ($elevated) {
    try { $tpmPresent = (Get-Tpm -ErrorAction Stop).TpmPresent } catch { }
    try {
        $wt = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop
        if ($wt) { $tpmVersion = ($wt.SpecVersion -split ',')[0].Trim() }
    } catch { }
    try {
        $enc = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$($env:SystemDrive)'" -ErrorAction Stop
        if ($enc) { $bitlocker = if ($enc.ProtectionStatus -eq 1) { 'On' } else { 'Off' } }
    } catch { }
}

$partStyle = $null
try {
    $bootDisk = Get-Disk -ErrorAction Stop | Where-Object { $_.IsBoot -or $_.IsSystem } | Select-Object -First 1
    if ($bootDisk) { $partStyle = [string]$bootDisk.PartitionStyle }
} catch { }

# Verdict, a plain explanation and what to do
$verdict = 'CHECK'
[System.Collections.Generic.List[string]] $notes = @()
[System.Collections.Generic.List[string]] $todo = @()
if ($firmware -eq 'Legacy') {
    $verdict = 'LEGACY'
    $summary = 'This PC starts in the old BIOS (Legacy) mode, so Secure Boot is not used and the certificate expiry does not stop it from starting.'
    $todo.Add('Nothing urgent. Windows 11 and Secure Boot need UEFI mode: a technician can convert the disk with MBR2GPT and switch the firmware to UEFI.')
} elseif ($sbEnabled -eq $false) {
    $verdict = 'SB-OFF'
    $summary = 'Secure Boot is turned off. Windows does not install the new certificates while it is off.'
    $todo.Add('If you do not know why it was turned off, leave it to a technician: turning it on can stop some Linux or older systems from starting.')
    $todo.Add('If you turn it on later, run this check again after the next Windows updates.')
} elseif ($sbEnabled -eq $true -and -not $elevated) {
    $verdict = 'CHECK'
    $summary = 'Secure Boot is on, but the certificates can only be read as Administrator.'
    $todo.Add('Run the check again as Administrator (right-click PowerShell > Run as administrator, or double-click "Run Secure Boot check.cmd").')
} elseif ($sbEnabled -eq $true -and $uefiRead -ne 'OK') {
    $verdict = 'CHECK'
    $summary = 'Secure Boot is on, but Windows could not read the certificate lists (KEK / DB) from the firmware, so it is not known whether the 2023 certificates are there.'
    if ($uefiReadError) { $notes.Add("Read error: $uefiReadError") }
    $todo.Add('Restart the PC and run the check again as Administrator.')
    $todo.Add('If it still fails, the firmware may block reading these variables: look for a BIOS/UEFI update from the PC maker.')
} elseif ($sbEnabled -eq $true) {
    if ($db2023 -eq $true -and $kek2023 -eq $true) {
        $verdict = 'READY'
        $summary = 'Secure Boot is on and the new 2023 certificates are installed. Nothing to do.'
        if ($bootMgr2023 -eq $false) { $todo.Add('Windows has not switched to the 2023-signed boot manager yet. It does this by itself: keep installing updates and restart now and then.') }
    } elseif ($db2023 -eq $true -or $kek2023 -eq $true) {
        $verdict = 'PARTIAL'
        $summary = 'Only part of the new 2023 certificates is installed.'
        if ($db2023 -ne $true) { $notes.Add('Windows UEFI CA 2023 is not in the DB.') }
        if ($kek2023 -ne $true) { $notes.Add('Microsoft Corporation KEK 2K CA 2023 is not in the KEK. This one often needs a firmware (BIOS/UEFI) update from the PC maker.') }
        $todo.Add('Install all Windows updates and restart the PC twice.')
        $todo.Add('Look for a BIOS/UEFI update on the PC maker''s support page for your model.')
    } else {
        $verdict = 'ACTION'
        $summary = 'Secure Boot is on, but the new 2023 certificates are not installed yet.'
        $todo.Add('Install all Windows updates (Settings > Windows Update) and restart the PC twice. Windows adds the certificates by itself on supported PCs.')
        $todo.Add('If they are still missing after that, look for a BIOS/UEFI update on the PC maker''s support page.')
        $todo.Add('The old certificates have expired: the PC keeps starting, but it no longer gets boot security fixes.')
    }
    if (-not $svcKey) { $notes.Add('This Windows build does not know about the certificate update yet: install the latest Windows updates first.') }
} else {
    $summary = 'The Secure Boot state could not be read.'
    $todo.Add('Run the check again as Administrator.')
}
if ($keysEmpty) { $notes.Add('The Secure Boot keys are empty (PK, KEK and DB). Restore the factory default keys in the firmware setup before turning Secure Boot on.') }
elseif ($setupMode -eq $true) { $notes.Add('The firmware is in Setup Mode (no Platform Key).') }
if ($verdict -eq 'READY' -and $dbUefi23 -eq $false) { $notes.Add('Microsoft UEFI CA 2023 (used by Linux and some tools) is not in the DB. Windows itself does not need it.') }
if ($svcError) { $notes.Add("Windows reported error $svcError while updating the certificates (System event log, source TPM-WMI).") }
if ($bitlocker -eq 'On' -and $verdict -in @('ACTION', 'PARTIAL', 'SB-OFF')) { $todo.Add('BitLocker is on: write down your recovery key (aka.ms/myrecoverykey) before a BIOS update or Secure Boot change.') }

$result = [pscustomobject]@{
    ComputerName     = $env:COMPUTERNAME
    Verdict          = $verdict
    Summary          = $summary
    Windows          = if ($os) { '{0} (build {1})' -f $os.Caption, $os.BuildNumber } else { $null }
    Firmware         = $firmware
    SecureBoot       = $sbEnabled
    UefiRead         = $uefiRead
    UefiReadError    = $uefiReadError
    SetupMode        = $setupMode
    KEK_2023         = $kek2023
    DB_WindowsCA2023 = $db2023
    DB_UEFICA2023    = $dbUefi23
    DB_OptionROM2023 = $dbOprom23
    BootMgr2023      = $bootMgr2023
    ServicingStatus  = $servicing
    ServicingError   = $svcError
    LastSBEvent      = $lastEvent
    TPMPresent       = $tpmPresent
    TPMVersion       = $tpmVersion
    PartitionStyle   = $partStyle
    BitLocker        = $bitlocker
    BIOSVendor       = if ($bios) { $bios.Manufacturer } else { $null }
    BIOSVersion      = if ($bios) { $bios.SMBIOSBIOSVersion } else { $null }
    BIOSDate         = if ($bios -and $bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { $null }
    Notes            = @($notes)
    WhatToDo         = @($todo)
    Elevated         = $elevated
}
# Show a short set of properties by default (no format file needed); Format-List * shows them all
$shown = [string[]]@('ComputerName', 'Verdict', 'SecureBoot', 'KEK_2023', 'DB_WindowsCA2023', 'Summary')
$result | Add-Member -MemberType MemberSet -Name PSStandardMembers -Value ([System.Management.Automation.PSMemberInfo[]]@(
    [System.Management.Automation.PSPropertySet]::new('DefaultDisplayPropertySet', $shown)))

function Format-YesNo($v) { if ($null -eq $v) { '-' } elseif ($v -is [bool]) { if ($v) { 'Yes' } else { 'No' } } else { [string]$v } }
$lines = [ordered]@{
    'Firmware'                    = $firmware
    'Certificates read'           = $(switch ($uefiRead) { 'OK' { 'Yes' } 'NotAdmin' { 'No (not Administrator)' } 'NotUEFI' { '-' } default { 'No (firmware read failed)' } })
    'Secure Boot on'              = Format-YesNo $sbEnabled
    'KEK 2K CA 2023'              = Format-YesNo $kek2023
    'Windows UEFI CA 2023 (DB)'   = Format-YesNo $db2023
    'Microsoft UEFI CA 2023 (DB)' = Format-YesNo $dbUefi23
    '2023 boot manager'           = Format-YesNo $bootMgr2023
    'TPM'                         = $(if ($tpmVersion) { $tpmVersion } else { Format-YesNo $tpmPresent })
    'BitLocker'                   = Format-YesNo $bitlocker
    'BIOS'                        = ('{0} {1} {2}' -f $result.BIOSVendor, $result.BIOSVersion, $result.BIOSDate).Trim()
}

# ---- Plain words (-Explain) ----
if (-not $Explain) {
    if (-not $elevated) { Write-Warning 'Not running as Administrator: the certificates, TPM and BitLocker cannot be read. Run PowerShell as administrator.' }
} else {
$colors = @{ READY = 'Green'; PARTIAL = 'Yellow'; ACTION = 'Red'; 'SB-OFF' = 'Yellow'; LEGACY = 'Cyan'; CHECK = 'Gray' }
Write-Host ''
Write-Host '  Secure Boot certificate check' -ForegroundColor White
Write-Host ('  ' + $env:COMPUTERNAME + $(if ($result.Windows) { ' - ' + $result.Windows } else { '' })) -ForegroundColor DarkGray
if (-not $elevated) {
    Write-Host ''
    Write-Host '  !! Not running as Administrator: the certificates, TPM and BitLocker cannot be read.' -ForegroundColor Black -BackgroundColor Yellow
    Write-Host '     Run PowerShell as administrator, or double-click "Run Secure Boot check.cmd".' -ForegroundColor Yellow
}
Write-Host ''
Write-Host '  Result: ' -NoNewline; Write-Host $verdict -ForegroundColor $colors[$verdict]
Write-Host "  $summary"
Write-Host ''
foreach ($k in $lines.Keys) { Write-Host ('  {0,-29} {1}' -f $k, $lines[$k]) }
if ($notes.Count) { Write-Host ''; foreach ($n in $notes) { Write-Host "  Note: $n" -ForegroundColor DarkYellow } }
if ($todo.Count) {
    Write-Host ''; Write-Host '  What to do:' -ForegroundColor White
    $i = 0; foreach ($t in $todo) { $i++; Write-Host "  $i. $t" }
}
}

# ---- HTML report (-Report) ----
if ($Report) {
    if (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
    $htmlPath = Join-Path $OutputPath ('SecureBootCheck-{0}-{1}.html' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
    function ConvertTo-Html5([string]$s) { [System.Net.WebUtility]::HtmlEncode($s) }
    $hex = @{ READY = '#1a7f37'; PARTIAL = '#9a6700'; ACTION = '#b42318'; 'SB-OFF' = '#9a6700'; LEGACY = '#0969da'; CHECK = '#57606a' }
    $rows = foreach ($k in $lines.Keys) { "<tr><th>$(ConvertTo-Html5 $k)</th><td>$(ConvertTo-Html5 ([string]$lines[$k]))</td></tr>" }
    $more = [ordered]@{ 'Microsoft Option ROM UEFI CA 2023 (DB)' = Format-YesNo $dbOprom23; 'Setup Mode' = Format-YesNo $setupMode
        'Servicing status' = Format-YesNo $servicing; 'Servicing error' = Format-YesNo $svcError; 'Last Secure Boot event' = Format-YesNo $lastEvent
        'System disk' = Format-YesNo $partStyle; 'Run as Administrator' = Format-YesNo $elevated }
    $rows += foreach ($k in $more.Keys) { "<tr><th>$(ConvertTo-Html5 $k)</th><td>$(ConvertTo-Html5 ([string]$more[$k]))</td></tr>" }
    $adminHtml = if (-not $elevated) { '<p class="admin">Not run as Administrator: the certificates, TPM and BitLocker could not be read. Run it again as administrator, or double-click "Run Secure Boot check.cmd".</p>' } else { '' }
    $noteHtml = if ($notes.Count) { '<ul class="notes">' + (($notes | ForEach-Object { "<li>$(ConvertTo-Html5 $_)</li>" }) -join '') + '</ul>' } else { '' }
    $todoHtml = if ($todo.Count) { '<h2>What to do</h2><ol>' + (($todo | ForEach-Object { "<li>$(ConvertTo-Html5 $_)</li>" }) -join '') + '</ol>' } else { '' }
    $html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Secure Boot check - $(ConvertTo-Html5 $env:COMPUTERNAME)</title><style>
body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#f4f6f9;color:#1f2328}
.wrap{max-width:760px;margin:32px auto;background:#fff;border-radius:14px;padding:28px 34px;box-shadow:0 4px 24px rgba(0,0,0,.07)}
h1{font-size:22px;margin:0} h2{font-size:16px;margin:22px 0 8px} .muted{color:#6e7781;font-size:13px}
.verdict{display:inline-block;color:#fff;border-radius:16px;padding:4px 14px;font-weight:600;margin:18px 0 8px;background:$($hex[$verdict])}
.summary{font-size:16px;margin:4px 0 6px} table{border-collapse:collapse;width:100%;font-size:14px;margin-top:8px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #eaeef2} th{font-weight:500;color:#57606a;width:52%}
ol li,ul li{margin:5px 0} ul.notes{color:#9a6700} .foot{margin-top:26px;font-size:13px;color:#6e7781;border-top:1px solid #eaeef2;padding-top:14px}
a{color:#0969da} .admin{background:#fff8c5;border:1px solid #d4a72c;border-radius:8px;padding:10px 14px;color:#4d3800}
</style></head><body><div class="wrap">
<h1>Secure Boot certificate check</h1>
<div class="muted">$(ConvertTo-Html5 $env:COMPUTERNAME) &middot; $(ConvertTo-Html5 ([string]$result.Windows)) &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</div>
$adminHtml
<div class="verdict">$verdict</div>
<p class="summary">$(ConvertTo-Html5 $summary)</p>
$noteHtml
$todoHtml
<h2>Details</h2>
<table>$($rows -join '')</table>
<p class="foot">Microsoft's 2011 Secure Boot certificates expired in June and October 2026 (KB5062710). This check is read-only: nothing was changed.<br>
Free tool by <a href="https://fixmaple.com">Fixmaple</a> v$ToolVersion &middot; Fixmaple checks and fixes the common PC problems (internet, printer, sound, updates, slow PC) in a few clicks.</p>
</div></body></html>
"@
    [System.IO.File]::WriteAllText($htmlPath, $html, ([System.Text.UTF8Encoding]::new($true)))
    Write-Host ''
    Write-Host "  Report: $htmlPath" -ForegroundColor DarkGray
    if ($Open) { Start-Process $htmlPath }
}
if ($Explain) {
    Write-Host '  Free tool by Fixmaple - https://fixmaple.com' -ForegroundColor DarkGray
    Write-Host ''
    if ($PassThru) { $result }   # -Explain prints instead of returning, unless -PassThru
} else {
    $result
}
