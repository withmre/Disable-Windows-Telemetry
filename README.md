# Disable-WinTelemetry

> Repository: <https://github.com/withmre/Disable-Windows-Telemetry>

A conservative, reversible PowerShell script to disable Microsoft telemetry and
harden privacy on **Windows 11 Home** (builds 21H2 → 25H2). Ships with a
double-clickable `.bat` launcher so anyone can use it.

The guiding principle: **break nothing**. No app removal, no core service
disabling, no hosts editing — every change is backed up and can be rolled back
with a single command.

## Features

- **Tiered hardening** — apply only what you are comfortable with:
  - **Tier 1** (HKCU, no admin): advertising ID, typing/inking collection,
    tailored experiences, sponsored content, Bing/Cortana, search location...
  - **Tier 2** (HKLM + service, admin): `AllowTelemetry = 0` (Security level),
    DiagTrack service disabled.
  - **Tier 3** (`-Aggressive`, admin): dmwappushservice, Windows Error
    Reporting, Compatibility Appraiser task.
  - **Tier 4** (admin): advanced telemetry hardening — AutoLoggers ETW, device
    census, Recall/Windows AI, Wi-Fi Sense, Delivery Optimization, CEIP/SQM,
    Copilot... All app-safe.
- **Read-only audit** (`-Audit`): analyzes 15 collection points, explains for
  each what Microsoft can receive and the risk level, then produces two reports:
  - **Exposure report**: real device identity, hardware UUIDs, MAC, IP (IPv4 +
    global IPv6), installed apps, devices, and what it means concretely.
  - **Secrets report**: Microsoft account emails + CIDs/PUIDs + auth tokens,
  JWT tokens stored in Credential Manager (Xbox/MSA/GitHub/Roblox), real IP,
  top visited browser domains, size of DPAPI-encrypted password stores, Wi-Fi
  SSIDs + WPA keys. Everything read locally — **nothing is sent anywhere**.
- **Bilingual UI** (English UI; the audit also surfaces the localized names of
  devices and accounts as Windows stores them).
- **Reversible**: every modification is backed up to
  `%LOCALAPPDATA%\WinPrivacy\backup.json` and restored with `-Restore`.

## Safety guarantees

This script **never** does any of the following:

- ❌ Modifies the `hosts` file
- ❌ Removes UWP / Store apps (`Remove-AppxPackage`)
- ❌ Disables core services (Search, Xbox, Windows Update, Defender)
- ❌ Runs destructive `Remove-Item` on system paths
- ❌ Takes ownership of TrustedInstaller-owned registry keys
- ❌ Sends any data off the machine (the audit is 100% local)
- ❌ Decrypts DPAPI-protected passwords

Every registry key, service and scheduled task is checked for existence before
action, so the script behaves cleanly across the full range of Windows 11 builds.

## Usage

### Double-clickable launcher (simplest)

1. Place `privacy.bat` and `Disable-WinTelemetry.ps1` in the same folder.
2. Double-click `privacy.bat` and pick an option:

```
============================================================================
  WINDOWS 11 PRIVACY  -  Disable telemetry
============================================================================

  1 - Disable telemetry        (recommended: preview + confirmation)
  2 - Full mode + Tier 3       (aggressive: dmwappush, WER, AutoLogger)
  3 - Restore previous state   (rollback)
  4 - Preview only             (read-only, changes nothing)
  5 - Audit: analyze my machine (what Microsoft can see + risks)
  6 - Quit
```

### Command line

```powershell
# Preview, then confirmation, then apply (default interactive mode)
.\Disable-WinTelemetry.ps1

# Preview only (read-only)
.\Disable-WinTelemetry.ps1 -Preview

# Apply directly (admin required for Tier 2/3/4)
.\Disable-WinTelemetry.ps1 -Apply

# Apply including Tier 3 (more invasive)
.\Disable-WinTelemetry.ps1 -Apply -Aggressive

# Restore the last backup
.\Disable-WinTelemetry.ps1 -Restore

# Run the audit (read-only, no admin needed)
.\Disable-WinTelemetry.ps1 -Audit
```

### Parameters

| Parameter      | Description                                                       |
|----------------|-------------------------------------------------------------------|
| `-Apply`       | Apply directly after preview, without confirmation prompt.        |
| `-Preview`     | Show only the preview of changes (read-only).                     |
| `-Restore`     | Restore the state recorded in the last backup.                    |
| `-Audit`       | Read-only analysis of the machine + exposure/secrets reports.     |
| `-Aggressive`  | Enable Tier 3 (more invasive).                                    |
| `-NoBackup`    | Do not create a backup before modification (not recommended).     |
| `-Yes`         | Automatically answer yes to prompts (used after admin relaunch).  |

> If an `-Apply` shows `Errors: N`, these are typically registry keys owned by
> `TrustedInstaller` (e.g. some AutoLoggers) that even an Administrator cannot
> write without taking ownership — which this script deliberately does not do.
> The script's own summary prints a reminder in that case. These keys are left
> out of the apply set when they are unreachable, so the missing hardening is
> compensated by other disabled collectors (the DiagTrack service and the rest
> of the AutoLogger set are already off).

## How to revert

```powershell
.\Disable-WinTelemetry.ps1 -Restore
```

The backup is stored at `%LOCALAPPDATA%\WinPrivacy\backup.json` and contains
the original state of every modified key, service and task. Re-running `-Apply`
overwrites the previous backup, so restore **before** applying a second time if
you want to keep the oldest state.

Some changes (service start types in particular) only take full effect after a
reboot; the script will remind you.

## Compatibility

- **OS**: Windows 11 Home, builds 21H2 → 25H2. Each target is checked for
  existence before action, so missing keys/services/tasks on a given build are
  skipped cleanly.
- **PowerShell**: Windows PowerShell 5.1 (built-in) and PowerShell 7+ (`pwsh`).
  No PS7-only syntax. `try/catch` everywhere.
- **Architecture**: x64.

## Why a "Secrets report"?

Microsoft telemetry is one channel among many. The audit's secrets report is a
deliberate awareness tool: it shows in cleartext the accounts, tokens, IP
addresses and identifiers **already stored on the local disk** that any software
running as the current user (Microsoft included) can read. It does **not**
decrypt DPAPI-protected passwords and it never transmits anything — it is a
mirror held up to your own machine.

## License

MIT — see [LICENSE](LICENSE).

---

**Made by wmre**
Author signature (SHA-256 of "wmre"):
`09be9ec90ef4ad28a0442e824e4a4b03dec52017a71b28454cf192b7197883c9`
