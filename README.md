# Secure Boot certificate check (2026)

Does your Windows PC have the **new 2023 Secure Boot certificates**?

Microsoft's original Secure Boot certificates from 2011 **expired in 2026**: the KEK CA and the UEFI CA in June,
the Windows Production PCA on 19 October.
PCs that do not get the 2023 replacements keep starting, but they no longer receive security fixes
for the Windows boot manager and Secure Boot. This free script tells you in plain words where your
PC stands and what to do.

- Read-only: changes nothing in the firmware, Secure Boot, the registry or Windows.
- One file, no install. Windows PowerShell 5.1 and PowerShell 7.
- Works on any Windows display language.

## Run it

**Easiest:** download the ZIP (green **Code** button > **Download ZIP**), unpack it and double-click
**`Run Secure Boot check.cmd`**. It asks for Administrator rights, explains the result in plain words,
saves the HTML report next to the script and opens it in your browser.

**From PowerShell** (as Administrator):

```powershell
Unblock-File .\Test-SecureBootCerts.ps1
.\Test-SecureBootCerts.ps1
```

It returns one object. A short set of properties is shown; all of them are there:

```powershell
.\Test-SecureBootCerts.ps1 | Format-List *          # every field
(.\Test-SecureBootCerts.ps1).Verdict                # just the verdict word
.\Test-SecureBootCerts.ps1 -Explain                 # plain words + what to do (no object returned)
.\Test-SecureBootCerts.ps1 -Report -Open            # HTML report in the current folder, opened
.\Test-SecureBootCerts.ps1 -OutputPath C:\Reports   # HTML report in that folder
```

`SecureBootCheck-<PC>-<date>.html` is only written with `-Report`, `-OutputPath` or `-Open`.
Without Administrator rights it still reads whether Secure Boot is on, warns, and returns verdict `CHECK`
when the certificates could not be read.

**"Missing" vs "could not be read":** `UefiRead` is `OK`, `NotAdmin`, `NotUEFI` or `Failed`, and
`UefiReadError` holds the error code and message when the firmware refused the read. A certificate field
(`KEK_2023`, `DB_WindowsCA2023`, ...) is `$false` only when the list was read and the certificate is not in it;
it is empty (`$null`) when the list could not be read, and the verdict is then `CHECK`, never `ACTION`.
Useful when an RMM tool runs the script as SYSTEM:

```powershell
$r = .\Test-SecureBootCerts.ps1
if ($r.UefiRead -ne 'OK') { "Could not read: $($r.UefiRead) $($r.UefiReadError)" } else { $r.Verdict }
```

## What the result means

| Result | Meaning | What to do |
|---|---|---|
| **READY** | Secure Boot is on and the 2023 certificates are installed. | Nothing. |
| **PARTIAL** | Only part of the 2023 certificates is installed (often the KEK is missing). | Install all Windows updates, restart twice, update the BIOS/UEFI from the PC maker. |
| **ACTION** | Secure Boot is on, but no 2023 certificates yet. | Install all Windows updates and restart twice. If still missing, update the BIOS/UEFI. |
| **SB-OFF** | Secure Boot is turned off. Windows does not install the new certificates. | Leave it to a technician if you do not know why it is off. |
| **LEGACY** | The PC starts in old BIOS mode; Secure Boot is not used. | Nothing urgent. |
| **CHECK** | The Secure Boot data could not be read (see `UefiRead`). | Run again as Administrator. If it still fails, update the BIOS/UEFI. |

If BitLocker is on, the script reminds you to save your recovery key before any BIOS update or Secure Boot change.

## What it checks

- Firmware type (UEFI / Legacy BIOS), Secure Boot on/off, Setup Mode, whether keys are provisioned
- `Microsoft Corporation KEK 2K CA 2023` in the KEK
- `Windows UEFI CA 2023`, `Microsoft UEFI CA 2023` and `Microsoft Option ROM UEFI CA 2023` in the DB
- Windows servicing status of the certificate update (`UEFICA2023Status`, `UEFICA2023Error`,
  `WindowsUEFICA2023Capable`) and the latest Secure Boot event (TPM-WMI)
- TPM, system disk (GPT/MBR), BitLocker on the system drive, BIOS vendor / version / date

Certificate names and registry values follow Microsoft
[KB5062710](https://support.microsoft.com/help/5062710) and
[KB5068202](https://support.microsoft.com/help/5068202).
Always check Microsoft's current guidance before changing firmware or Secure Boot settings.

## See also: Microsoft's own scripts (for fleets)

Recent Windows updates put Microsoft's sample scripts in `C:\Windows\SecureBoot\ExampleRolloutScripts`
(also at [aka.ms/getsecureboot](https://aka.ms/getsecureboot), "Deployment and Monitoring Samples").
`Detect-SecureBootCertUpdateStatus.ps1` collects the status as JSON for Intune / GPO, and
`Aggregate-SecureBootData.ps1` and the orchestrator scripts help with a managed rollout.
For many managed PCs, start there. This script is for one PC and a person reading the result:
a plain verdict, what to do next, and the BitLocker recovery key reminder.

## Many PCs, or more than Secure Boot?

This free version checks the PC it runs on. **[Fixmaple](https://fixmaple.com)** checks a whole office over
the network (CSV + HTML report), and fixes the common PC problems in a few clicks: no internet, printer,
sound, camera, Windows Update stuck, slow PC, full disk.

## License

MIT - see [LICENSE](LICENSE). Made by a sysadmin from Bulgaria.
