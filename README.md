# Secure Boot Readiness Checker 2.1.0

Read-only Windows audit of Microsoft Secure Boot certificate **presence**. This release fixes the confusion between Windows, third-party and Option ROM CAs in version 2.0.1. It is a focused detection fix, not a complete 2026 transition compliance engine.

## Certificate identities and policy

Certificates are extracted from bounded `EFI_SIGNATURE_LIST` structures, decoded as X.509, and matched by the DER certificate's Microsoft-published SHA-1 thumbprint. A subject name, issuer name, ASCII substring, or signature owner GUID is not sufficient. SHA-1 is used as the published certificate identifier, not as signature validation or a security attestation.

| Certificate | Variable | SHA-1 thumbprint | Required |
| --- | --- | --- | --- |
| Microsoft Corporation KEK 2K CA 2023 | KEK | 459AB6FB5E284D272D5E3E6ABC8ED663829D632B | Always |
| Windows UEFI CA 2023 | db | 45A0FA32604773C82433C3B7D59E7466B3AC0C67 | Always |
| Microsoft UEFI CA 2023 | db | B5EEB4A6706048073F0ED296E7F580A790B59EAA | With `-RequireThirdPartyCA` |
| Microsoft Option ROM UEFI CA 2023 | db | 3FB39E2B8BD183BF9E4594E72183CA60AFCD4277 | With `-RequireOptionRomCA` |

Select the additional requirements from your boot policy, Linux/third-party boot application dependencies and hardware inventory. Their absence alone does not fail a Windows-only baseline. The script does not infer hardware dependencies. Microsoft's OEM guidance also recommends including Microsoft UEFI CA 2023 when retaining the third-party 2011 CA for Windows Update transition logic; select `-RequireThirdPartyCA` for that policy.

## Run

Copy only `SecureBootReadinessChecker.ps1`; no module, certificate download or network access is needed at runtime. Requires Windows PowerShell 5.1+ and Windows SecureBoot cmdlets. Run elevated or as LocalSystem for UEFI access.

```powershell
.\SecureBootReadinessChecker.ps1 -Detailed
.\SecureBootReadinessChecker.ps1 -RequireThirdPartyCA -RequireOptionRomCA
.\SecureBootReadinessChecker.ps1 -ExportJson -ExportCsv -ExportHtml -OutputPath C:\Audit
.\SecureBootReadinessChecker.ps1 -ExportHtml -OpenReport
.\SecureBootReadinessChecker.ps1 -Quiet
```

The audit never writes registry/UEFI variables, changes firmware, suspends BitLocker, runs deployment tasks or restarts Windows. Explicit exports create report files/directories. `-OpenReport` opens the exported HTML in the default application.

## Evidence and status

Each CA has `Present`, `Absent` or `Unknown` state. `Absent` requires a successfully parsed variable with no matching certificate and no unhandled signature types. Read errors, malformed lists and unrecognised key formats cannot establish absence. RSA key-only enrollment is not implemented and produces `Unknown` for a certificate that cannot otherwise be identified. SHA256 hash entries are handled structurally and cannot satisfy certificate checks.

PK, KEK, db and dbx are collected independently. A PK read failure cannot erase valid DB evidence. An exception from `Confirm-SecureBootUEFI` leaves firmware/Secure Boot status unknown; it does not prove Legacy BIOS.

| Status | Meaning | Quiet exit code |
| --- | --- | --- |
| READY | Secure Boot enabled and all selected certificate presence checks pass; nonempty, structurally parsed DBX | 0 |
| READY WITH WARNING | Selected certificates and Secure Boot verified, DBX empty or unverified | 1 |
| ACTION REQUIRED | A selected certificate is demonstrably absent, or Secure Boot is disabled | 2 |
| UNKNOWN | Required evidence is unverified and no definite failure was found | 9 |

Known failures take precedence over unknowns; inspect individual fields to find both. Exit code 3 remains reserved for compatibility but is not emitted from an ambiguous firmware error. Without `-Quiet`, successful report execution returns 0 even for findings (existing behavior); consume `Status` from exports instead.

`Score` is retained as a descriptive 0–100 measure of the original five checks. It is **not** a compliance gate: an additional required CA can be missing even at score 100. `READY` means only that the selected presence checks passed. It does not confirm the active 2023-signed boot manager, recovery media readiness, completed servicing deployment, revocation coverage, or the latest DBX. A structurally valid DBX can contain only a placeholder. `DBXCurrency` is always `Not assessed`. `AvailableUpdates` is collected as context and never treated as proof of completion. OEM ownership is not inferred from certificate name substrings.

## MECM / Power BI exports

JSON, CSV, console, HTML and quiet output distinguish all three DB CAs. Flat CSV fields are suitable for staging in a MECM reporting workflow and importing into Power BI. No WMI class or inventory configuration is created automatically.

Use the explicit `KEK2023State`, `WindowsUEFICA2023State`, `MicrosoftUEFICA2023State`, `OptionRomUEFICA2023State` columns for filters and compliance rules. `RequiredCertificates`, `MissingCertificates`, `UnknownCertificates`, context switches, per-variable read states and errors are also exported.

Compatibility changes:

- `DB2023Present` and `DetectedDB2023` now refer **only to Windows UEFI CA 2023**. Update any dashboards that interpreted this as any Microsoft 2023 CA.
- `WindowsUEFICA2023Present` is the explicit equivalent of `DB2023Present`.
- Presence booleans are nullable: `true`/`false`/`null` in JSON; `True`/`False`/empty in CSV. Use state columns to avoid counting unknowns as missing.
- `DBXPresent` means at least one entry in a structurally parsed DBX, not current revocations. It is null on read/parse failure.
- The report schema is versioned as `2.1.0`.

## Tests

```powershell
pwsh -NoProfile -File .\tests\Run-Tests.ps1
```

Dependency-free regression runner, exercised with PowerShell 7.4.13 on Linux. Tests use synthetic EFI containers with real public Microsoft DER fixtures, copied-CN certificates, malformed lengths, truncated entries, multiple lists/entries, optional policies, missing/unreadable variables, independent reads, nullable fields, quiet exit codes and JSON/CSV/HTML exports. Hardware, registry and Windows cmdlets are mocked. Native Windows PowerShell 5.1 execution and physical firmware access still require a Windows pilot; they were not exercised in this environment.

## Sources

Microsoft guidance checked on 2026-12-14:

- [Windows Secure Boot Key Creation and Management Guidance](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-secure-boot-key-creation-and-management-guidance?view=windows-11), sections 1.3.4.3, 1.4.1 and 1.6.
- [Windows Secure Boot certificate expiration and CA updates](https://support.microsoft.com/en-us/servicing/os/secure-boot/2025/06/windows-secure-boot-certificate-expiration-and-ca-updates).
- [Microsoft Secure Boot Objects](https://github.com/microsoft/secureboot_objects), the certificate binaries used to verify identities and build tests. See fixture provenance and Microsoft license in `tests/fixtures`.

Based on upstream commit `28e5e029031ff575200c7aad6678e58e597cc2a7`. Nothing is published automatically.

## Author and license

Lijane Consulting — https://lijaneconsulting.com. Project MIT license in `LICENCE`. Microsoft test fixtures retain their separate BSD-2-Clause-Patent license.
