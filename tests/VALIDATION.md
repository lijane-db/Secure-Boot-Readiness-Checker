# Validation record

Date: 2026-12-14

- Source baseline: lijane-db/Secure-Boot-Readiness-Checker `28e5e029031ff575200c7aad6678e58e597cc2a7`.
- Runtime: PowerShell 7.4.13, Linux x64.
- Command: `pwsh -NoLogo -NoProfile -File tests/Run-Tests.ps1`.
- Result: `PASS: 61 assertions`.
- PowerShell syntax parser: no errors.
- `git diff --check`: passed.
- All five public DER fixtures compared byte-for-byte with Microsoft repository commit `81b51ff1a4bcbba9f61464df6c2d9413b86f687d`.
- JSON, CSV and HTML exports exercised with mocked Windows APIs; no real machine audit performed.
- No GitHub push, release, pull request, UEFI writes, registry writes, deployment or device remediation.

## Windows pilot still required

Run elevated Windows PowerShell 5.1 on representative OEM devices and compare the explicit certificate state columns with the firmware certificate inventory. Test a non-elevated run to check Unknown evidence reporting. Export with the policy flags matching the fleet; verify that Power BI/MECM reports preserve null/Unknown rather than interpreting them as absence. This environment cannot validate actual firmware access, SecureBoot cmdlet availability, Windows PowerShell 5.1 behavior or boot manager state.
