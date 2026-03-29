# WinPurge

**Take back your Windows 11.**

[![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-blue?logo=powershell&logoColor=white)](https://docs.microsoft.com/en-us/powershell/)
[![Windows 11](https://img.shields.io/badge/Windows-11-0078D4?logo=windows11&logoColor=white)](https://www.microsoft.com/windows/windows-11)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![No Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)](#requirements)

---

![WinPurge Dashboard](screenshots/dashboard.png)

![RunScanner.bat Launcher](screenshots/bat.png)

---

## What It Does

- **Scans** your system across four domains: privacy/telemetry, bloatware, services, and security misconfigurations
- **Launches a local browser dashboard** with color-coded findings and one-click Apply / Reverse buttons
- **Auto-verifies** every fix immediately after applying it -- no guessing whether it worked
- **Backs up everything** with SHA256-verified JSON snapshots so you can reverse any change

---

## Features

| Feature | Details |
|---------|---------|
| **Local HTTP Dashboard** | Interactive UI served on `http://localhost:8765` -- no cloud, no phoning home |
| **Four Scan Categories** | Privacy/Telemetry, Bloatware, Services, Security |
| **One-Click Fixes** | Apply, auto-verify, and reverse from the browser |
| **Session Authentication** | Unique GUID token generated per run; all API calls require `X-Session-Token` |
| **CORS Lockdown** | `Access-Control-Allow-Origin` restricted to `localhost` only |
| **Security Headers** | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` on every response |
| **SHA256 Backup Integrity** | Backup JSON is hashed; tampered backups are rejected on load |
| **Dangerous Reverse Protection** | High-risk reversals (e.g., re-enabling SMBv1) require typing `CONFIRM` |
| **VM Auto-Detection** | Detects Proxmox/QEMU, VMware, VirtualBox, Hyper-V and excludes guest agent services |
| **Protected Package Handling** | System packages that cannot be removed get registry-based or policy-based mitigations |
| **Windows AI / Copilot Blocking** | Group Policy + Firewall outbound block + scheduled task disable |
| **Adobe ARM Persistence Kill** | Disables the service *and* the scheduled task that re-enables it |
| **Windows Event Log Audit Trail** | Every fix and reversal logged under source `Win11Scanner` with structured Event IDs |
| **Transcript & Error Logging** | Full PowerShell transcript with auto-rotation at 5 MB |

---

## Quick Start

### Option A -- Double-click (easiest)

1. Place `Win11Scanner.ps1` and `RunScanner.bat` in the same folder
2. Double-click **`RunScanner.bat`**
3. Accept the UAC prompt
4. The dashboard opens automatically in your default browser

### Option B -- PowerShell directly

```powershell
# Right-click PowerShell -> Run as Administrator
.\Win11Scanner.ps1

# Or with a custom port
.\Win11Scanner.ps1 -Port 8766
```

> **Keep the PowerShell window open while using the dashboard.** Closing it stops the HTTP server.

### Requirements

- Windows 11 (tested on 22H2, 23H2, 24H2)
- PowerShell 5.1 (built into Windows 11 -- zero install)
- Administrator privileges
- A modern browser (Chrome, Edge, Firefox)

---

## Dashboard Guide

### Color Codes

| Color | Meaning |
|:-----:|---------|
| :red_circle: **Red** | Fix needed -- apply recommended |
| :yellow_circle: **Yellow** | Review -- may want to change depending on your use case |
| :green_circle: **Green** | OK -- no action needed |

### Row Buttons

| Button | Action |
|--------|--------|
| **Help** | Explains what the item is, why it matters, and what the fix does |
| **Apply** | Executes the fix and runs an automatic verification test |
| **Reverse** | Restores the original value from the backup JSON |

After applying, each row displays a badge: **Verified** (green) on success or **Test Failed** (red) if something went wrong.

### Filter Bar

Use the filter buttons at the top of the dashboard to narrow your view:

`Fix Needed` | `Review` | `OK` | `All`

---

## Security

| Mechanism | How It Works |
|-----------|--------------|
| **Session Token** | A unique GUID is generated at each run and embedded in the dashboard HTML. Every API call must include it as an `X-Session-Token` header. Missing or invalid tokens return `401 Unauthorized`. |
| **CORS** | `Access-Control-Allow-Origin` is locked to `http://localhost:{port}` only. |
| **Bounds Checking** | All API endpoint IDs are validated against the findings list before execution. |
| **Security Headers** | `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY` on all responses. |
| **Backup Integrity** | The backup JSON file is SHA256-hashed on write. On load, the hash is recalculated and compared -- mismatches cause the backup to be rejected and the event logged. |
| **Dangerous Reverse Protection** | High-risk reversals (like re-enabling SMBv1) require the user to type `CONFIRM` in a dialog before execution. |

---

## VM Support

WinPurge auto-detects virtual machine environments by checking WMI model strings, BIOS manufacturer, and the presence of guest agent services. When a VM is detected, guest-critical services are automatically excluded from scan results.

**Services that are never flagged in VM environments:**

| Service | Platform |
|---------|----------|
| `QEMU-GA` | Proxmox / QEMU Guest Agent |
| `spice-agent` / `spice-vdagent` | Proxmox Spice display agent |
| `VBoxService` | VirtualBox Guest Additions |
| `vmtoolsd` | VMware Tools |
| `virtio-win` | VirtIO drivers |

---

## Protected Packages

Some Windows 11 system packages (publisher `cw5n1h2txyewy`) cannot be removed via `Remove-AppxPackage`. WinPurge handles these with targeted mitigations instead:

| Package | Approach |
|---------|----------|
| `Microsoft.Windows.ContentDeliveryManager` | **Registry fix** -- disables all 16 ad-delivery and sponsored content keys |
| `MicrosoftWindows.Client.AIX` | **Advanced fix** -- Group Policy disable, Firewall outbound block, scheduled task disable |
| `MicrosoftWindows.Client.CoreAI` | **Advanced fix** -- same as AIX |
| All other protected packages | **YELLOW / Info Only** -- explains why removal is blocked and suggests manual mitigations |

---

## Audit Trail

Every fix applied and every reversal is written to the Windows Application Event Log under source **`Win11Scanner`**.

| Event ID | Meaning |
|:--------:|---------|
| `1001` | Scan completed |
| `1010` | Fix applied |
| `1020` | Fix reversed |

**To view:** Event Viewer -> Windows Logs -> Application -> filter by source `Win11Scanner`

---

## Configuration

Edit these values near the top of `Win11Scanner.ps1`:

```powershell
$script:verboseLog = $false   # Set to $true to log every service found during scan
```

Port defaults to `8765`. Override at runtime:

```powershell
.\Win11Scanner.ps1 -Port 8766
```

### Generated Files

All runtime files are written to the same directory as `Win11Scanner.ps1`:

```
Win11Scanner_dashboard.html     # Live dashboard (served by the HTTP server)
Win11Scanner_backup.json        # Registry/service state backups before fixes
Win11Scanner_backup.json.sha256 # Integrity hash for the backup file
Win11Scanner_error.log          # Timestamped error and info log
Win11Scanner_transcript.log     # Full PowerShell console transcript
```

---

## Adding New Checks

### New bloatware entry

Add a hashtable to `$bloatDefs`:

```powershell
@{N="Publisher.AppName"; H="Help text explaining why this is unwanted."}
```

If the app has publisher `cw5n1h2txyewy`, it will automatically be treated as a protected system package.

### New service entry

Add a hashtable to `$svcDefs`:

```powershell
@{N="ServiceName"; L="Display Label"; H="Help text."}
```

For services that should be set to **Manual** rather than Disabled, add `AdvFix="SetManual"`.

For services with a scheduled task that re-enables them (like Adobe ARM), add `AdvFix="AdobeARM"` and implement a custom handler.

### Excluding a service from scanning

Add the service name to `$vmExcludedServices`:

```powershell
$vmExcludedServices = @("QEMU-GA", "spice-agent", "YourServiceName")
```

---

## Known Limitations

- **Bloatware reverse (reinstall) is not supported.** Removed AppX packages cannot be restored by this tool. Reinstall from the Microsoft Store or via `winget`.
- **Firewall rules for AI endpoint blocking** do not support hostname-based filtering in PowerShell 5.1. Rules block outbound port 443 broadly and are identified by display name only.
- **Some Microsoft system packages** return error `0x80070032` on removal. These are handled with registry mitigations instead.
- **SMBv1 changes require a restart** to take full effect.
- **Windows updates may re-enable telemetry services** (particularly `wisvc` -- Windows Insider Service). Re-run the scanner after major updates.

---

## DISCLAIMER -- USE AT YOUR OWN RISK

**READ BEFORE USING**

This software is provided by Chemtron and contributors **"as is"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement.

**By downloading, running, or using WinPurge, you acknowledge and agree to the following:**

1. **System Modification Risk.** This tool makes changes to Windows registry keys, system services, scheduled tasks, AppX packages, Group Policy settings, and Windows Firewall rules. These are real, persistent changes to your operating system. Some changes may affect system behavior, application functionality, or Windows Update.

2. **No Guarantee of Safety.** While every effort has been made to ensure fixes are safe and reversible, Chemtron makes no guarantee that any fix will work correctly on your specific hardware, Windows build, OEM configuration, or software environment. Windows updates may change the behavior of any registry key, service, or setting targeted by this tool.

3. **No Liability.** In no event shall Chemtron, its contributors, or any affiliated parties be liable for any direct, indirect, incidental, special, exemplary, or consequential damages -- including but not limited to loss of data, system instability, broken functionality, failed Windows updates, application crashes, or inability to boot -- arising in any way out of the use of this software, even if advised of the possibility of such damage.

4. **Administrator Privileges.** This tool requires Administrator privileges to run. You are responsible for understanding the implications of running administrator-level software on your system.

5. **Backup Your System.** Always create a full system backup or restore point before applying any fixes. The built-in backup and reverse functionality is provided as a convenience and is not a substitute for a proper system backup.

6. **Not Professional Advice.** Nothing in this tool constitutes professional cybersecurity, legal, or IT advice. Settings that are appropriate for one environment may be inappropriate or harmful in another. Consult a qualified IT professional before making changes to production, business-critical, or shared systems.

7. **Virtual Machine Environments.** If running in a virtual machine (Proxmox, VMware, VirtualBox, Hyper-V), do not disable or remove guest agent services (QEMU Guest Agent, spice-agent, VMware Tools, etc.). The scanner attempts to detect VM environments and exclude these services, but this detection is not guaranteed to be complete on all configurations.

8. **Third-Party Software.** Fixes that target third-party software (Adobe, TeamViewer, LogMeIn, RustDesk, etc.) may break functionality of those applications. You are responsible for understanding the consequences of disabling services used by software you rely on.

**If you do not agree to these terms, do not use this software.**

---

## License

MIT License

Copyright (c) 2026 Chemtron

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

---

<p align="center">Maintained by <a href="https://github.com/Chemtron">Chemtron</a></p>
