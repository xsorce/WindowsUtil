# WindowsUtil

WindowsUtil is a portable Windows 10 and 11 service toolkit for system diagnostics, Wi-Fi and network troubleshooting, and targeted repairs. It runs from a USB drive using Windows' built-in .NET Framework. Powered by CureTech.

## Build and run

From the repository root on Windows, run `.\src\Build.ps1` in PowerShell. It uses the Windows .NET Framework C# compiler and writes `Package\WindowsUtil.exe`. Open that executable directly or copy it to a USB drive. There is no installer.

Run `Package\WindowsUtil.exe --self-test "C:\path\to\results"` to check diagnostics, the local network scan, report generation and a simulated updater file swap. The result is written to `smoke.txt` in the path you provide.

## Use the app

- **Overview** starts the read-only system scan and shows priority findings.
- **Network & Wi-Fi** measures the adapter, wireless link and local gateway. Internet probes require confirmation.
- **Tools → Outlook & Office** opens classic Outlook in safe mode and provides shortcuts to Microsoft's repair tools.
- **Tools → Performance comparison** records CPU, memory and disk use before and after a change while you repeat the same task.
- **Reports** copies a redacted summary or saves a Markdown, JSON or standalone HTML report.

WindowsUtil starts without administrator privileges. Repair actions ask for confirmation and are logged locally. Exported reports stay on the PC or wherever the technician chooses to save them.

## Portable utilities

In **Tools → Utilities**, check official sources and download the utilities needed for your service kit. Sysinternals tools are subject to the [Microsoft Sysinternals terms](https://learn.microsoft.com/en-us/sysinternals/license-terms). CrystalDiskInfo and Chris Titus WinUtil have their own publisher licenses. Third-party downloads and built executables are excluded from this repository.
