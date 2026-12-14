# Changelog

All notable changes to this project will be documented in this file.

## [2.1.0] - 2026-12-14

### Fixed

- Parse EFI signature lists and X.509 certificates; identify exact Microsoft certificates by thumbprint instead of ASCII substrings.
- Detect Windows, third-party and Option ROM 2023 CAs separately. Third-party CA alone no longer satisfies Windows readiness.
- Read each firmware variable independently and distinguish unknown evidence from proven absence, including nullable compatibility fields.
- Gate status on all required certificate checks, independently of the descriptive score. Firmware access errors no longer imply Legacy BIOS.
- Check DBX structure instead of byte count, explicitly leave DBX currency and boot manager migration unassessed.
- Escape firmware/error text in HTML reports.

### Added

- Optional third-party and Option ROM certificate requirements.
- Flat state, requirement and per-variable error fields in JSON/CSV and distinct CA output in console/HTML/quiet modes.
- Dependency-free regression suite and licensed Microsoft certificate fixtures.

### Compatibility

- `DB2023Present` now refers only to Windows UEFI CA 2023; unknown booleans are null.
- `UNKNOWN` has quiet exit code 9. `READY` assesses selected certificate presence, not full transition compliance.
- Validation: PowerShell 7.4.13 on Linux with mocked Windows APIs; real Windows/firmware validation remains pending.

## [2.0.1] - 2026-06-08

### Removed

* Removed TPM-WMI event analysis.
* The TPM-WMI event log is not consistently available across Windows versions and hardware vendors.

## [2.0] - 2026-06-05

### Added

* OEM Platform Key detection
* OEM Key Exchange Key detection
* AvailableUpdates registry value detection
* BitLocker status detection
* Firmware mode reporting
* Full certificate inventory display
* Enhanced HTML report
* OpenReport functionality

### Improved

* Improved Secure Boot certificate analysis
* Improved reporting experience
* Enhanced troubleshooting capabilities

---

## [1.8] - 2026-06-05

### Added

* Function-based architecture
* Modular report generation
* Centralized Result object

### Improved

* Code maintainability
* Export consistency

---

## [1.7] - 2026-06-05

### Added

* Central Result object
* Unified export structure

---

## [1.6] - 2026-06-05

### Added

* CSV export support

---

## [1.5] - 2026-06-05

### Added

* Quiet mode
* Exit codes for automation
* Intune and MECM integration support

---

## [1.4] - 2026-06-05

### Added

* TPM-WMI event analysis
* Secure Boot event reporting

---

## [1.3] - 2026-06-05

### Added

* HTML reporting
* Enhanced report formatting

---

## [1.2] - 2026-06-05

### Added

* JSON export support

---

## [1.1] - 2026-06-05

### Added

* Detailed mode
* Recommendation engine
* BIOS information reporting
* Improved Secure Boot analysis

---

## [1.0] - 2026-06-05

### Initial Release

* Secure Boot readiness assessment
* Microsoft KEK 2023 detection
* Microsoft DB 2023 detection
* DBX detection
* Readiness scoring
* Console reporting
