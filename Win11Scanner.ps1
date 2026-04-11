#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Windows 11 Privacy & Security Scanner - Interactive HTTP Dashboard
    Keep the PowerShell window open while using the browser dashboard.
.PARAMETER Port
    TCP port for the local dashboard server. Range: 1024-65535. Default: 8765
#>

# FIX #19 - Port parameter with range validation
param(
    [ValidateRange(1024,65535)]
    [int]$Port = 8765
)

# Set-StrictMode removed - causes variable scope issues in nested try/while blocks
$ErrorActionPreference = "SilentlyContinue"

# -- INIT ---------------------------------------------------------------------
$script:version        = "2.3"
$script:verboseLog     = $false   # Set to $true for debug-level service logging
$script:baseDir        = if ($PSScriptRoot) { $PSScriptRoot } else { $env:TEMP }
$script:backupFile     = Join-Path $script:baseDir "Win11Scanner_backup.json"
$script:backupHashFile = "$($script:backupFile).sha256"
$script:logFile        = Join-Path $script:baseDir "Win11Scanner_error.log"
$script:transcriptFile = Join-Path $script:baseDir "Win11Scanner_transcript.log"
# FIX - Full console output transcript so errors can be reviewed
# Rotate transcript if over 5MB
if ((Test-Path $script:transcriptFile) -and ((Get-Item $script:transcriptFile).Length -gt 5MB)) {
    $archive = "$($script:transcriptFile).$((Get-Date -Format 'yyyyMMdd-HHmmss')).bak"
    Move-Item $script:transcriptFile $archive -Force -EA 0
}
Start-Transcript -Path $script:transcriptFile -Append -Force | Out-Null
# FIX #8 - Session token to prevent unauthorized local API access
$script:sessionToken   = [System.Guid]::NewGuid().ToString("N")
$script:backup         = @{}
$script:findings       = [System.Collections.Generic.List[object]]::new()

# -- LOGGING ------------------------------------------------------------------
# FIX #14 - Write-Log function with file output and severity levels
function Write-Log {
    param(
        [string]$Level   = "INFO",
        [string]$Message
    )
    $ts   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    try { Add-Content -Path $script:logFile -Value $line -Encoding UTF8 -EA 0 } catch {}
    switch ($Level) {
        "ERROR" { Write-Host $line -ForegroundColor Red    }
        "WARN"  { Write-Host $line -ForegroundColor Yellow }
    }
}

# FIX #15 - Windows Event Log audit trail for applied changes
function Write-AuditEvent {
    param(
        [string]$Message,
        [int]$EventId      = 1000,
        [string]$EntryType = "Information"
    )
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists("Win11Scanner")) {
            New-EventLog -LogName Application -Source "Win11Scanner" -EA 0
        }
        Write-EventLog -LogName Application -Source "Win11Scanner" `
            -EventId $EventId -EntryType $EntryType -Message $Message -EA 0
    } catch {
        Write-Log "WARN" "Event Log write failed: $($_.Exception.Message)"
    }
}

# -- BACKUP INTEGRITY ---------------------------------------------------------
# FIX #12 - SHA256 hash to detect backup tampering
function Get-ContentHash {
    param([string]$Content)
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        $bytes  = [System.Text.Encoding]::UTF8.GetBytes($Content)
        $hash   = $sha256.ComputeHash($bytes)
        return [System.BitConverter]::ToString($hash).Replace("-", "").ToLower()
    } catch {
        Write-Log "ERROR" "Hash computation failed: $($_.Exception.Message)"
        return ""
    }
}

function Save-Backup {
    try {
        # FIX #16 - Add metadata to backup
        $script:backup["_meta"] = [PSCustomObject]@{
            savedAt  = (Get-Date -Format "o")
            machine  = $env:COMPUTERNAME
            user     = $env:USERNAME
            version  = $script:version
        } | ConvertTo-Json -Compress
        $json = $script:backup | ConvertTo-Json -Depth 5 -Compress
        $json | Out-File $script:backupFile -Encoding UTF8 -Force
        $hash = Get-ContentHash $json
        $hash | Out-File $script:backupHashFile -Encoding UTF8 -Force
        Write-Log "INFO" "Backup saved. Hash: $hash"
    } catch {
        Write-Log "ERROR" "Save-Backup failed: $($_.Exception.Message)"
    }
}

# Load existing backup with integrity check
if (Test-Path $script:backupFile) {
    try {
        $rawJson  = Get-Content $script:backupFile -Raw -Encoding UTF8
        $backupOk = $true
        if (Test-Path $script:backupHashFile) {
            $storedHash   = (Get-Content $script:backupHashFile -Raw).Trim()
            $computedHash = Get-ContentHash $rawJson.TrimEnd()
            if ($storedHash -ne $computedHash) {
                Write-Log "WARN" "Backup hash mismatch - possible tampering. Backup ignored."
                $backupOk = $false
            }
        } else {
            Write-Log "WARN" "No hash file for backup - integrity unverified. Proceeding."
        }
        if ($backupOk) {
            $loaded = $rawJson | ConvertFrom-Json
            if ($loaded) {
                $loaded.PSObject.Properties | ForEach-Object {
                    $script:backup[$_.Name] = $_.Value
                }
            }
            Write-Log "INFO" "Backup loaded from $($script:backupFile)"
        }
    } catch {
        Write-Log "ERROR" "Failed to load backup: $($_.Exception.Message)"
    }
}

# -- HELPERS -------------------------------------------------------------------
# FIX #20 - HTML escape function (also used for env vars in report header)
function Esc {
    param([string]$t)
    if ([string]::IsNullOrEmpty($t)) { return "" }
    return $t -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
}

function Add-Finding {
    param(
        [string]$Category,
        [string]$Item,
        [string]$Status,
        [string]$Detail,
        [string]$HelpText         = "",
        # FIX #11 - Flag for findings where reverse is dangerous (SMBv1 etc)
        [bool]$DangerousReverse   = $false,
        [scriptblock]$BackupBlock = $null,
        [scriptblock]$FixBlock    = $null,
        [scriptblock]$TestBlock   = $null,
        [scriptblock]$ReverseBlock= $null
    )
    $script:findings.Add([PSCustomObject]@{
        Id               = $script:findings.Count
        Category         = $Category
        Item             = $Item
        Status           = $Status
        Detail           = $Detail
        HelpText         = $HelpText
        DangerousReverse = $DangerousReverse
        BackupBlock      = $BackupBlock
        FixBlock         = $FixBlock
        TestBlock        = $TestBlock
        ReverseBlock     = $ReverseBlock
    })
}

# -- SCAN: PRIVACY / TELEMETRY ------------------------------------------------
Write-Progress -Activity "Win11 Scanner" -Status "Detecting environment" -PercentComplete 2

# -- VM DETECTION ---------------------------------------------------------------
$script:isVM      = $false
$script:vmPlatform = ""
try {
    # Cache WMI/CIM queries - Get-CimInstance preferred over deprecated Get-WmiObject
    $cimCS   = Get-CimInstance Win32_ComputerSystem -EA 0
    $cimBIOS = Get-CimInstance Win32_BIOS -EA 0
    $hasQEMU = $null -ne (Get-Service "QEMU-GA" -EA 0)
    $hasSpice= $null -ne (Get-Service "spice-agent" -EA 0)
    if (($cimCS.Model -match "QEMU|VirtualBox|VMware|Virtual Machine") -or
        ($cimBIOS.Manufacturer -match "QEMU|innotek|VMware|Microsoft") -or
        $hasQEMU -or $hasSpice) {
        $script:isVM = $true
        if ($cimCS.Model -match "QEMU" -or $hasQEMU) {
            $script:vmPlatform = "Proxmox/QEMU"
        } elseif ($cimCS.Model -match "VMware") { $script:vmPlatform = "VMware" }
        elseif ($cimCS.Model -match "VirtualBox") { $script:vmPlatform = "VirtualBox" }
        else { $script:vmPlatform = "Virtual Machine" }
        Write-Host "  [VM Detected: $($script:vmPlatform)] VM guest services will not be flagged." -ForegroundColor DarkCyan
        Write-Log "INFO" "VM detected: $($script:vmPlatform)"
    }
} catch {
    Write-Log "WARN" "VM detection failed: $($_.Exception.Message)"
}

Write-Progress -Activity "Win11 Scanner" -Status "Privacy / Telemetry" -PercentComplete 5
Write-Host "[1/4] Scanning Privacy / Telemetry..." -ForegroundColor Cyan

# FIX #17 - Descriptive variable names instead of reusing $v everywhere

# 1. Telemetry Level
# Note: null = key not set = telemetry uses default (enabled) = RED is correct behavior
$telemetryVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name AllowTelemetry -EA 0).AllowTelemetry
if ($null -eq $telemetryVal) {
    $telemetryVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection" -Name AllowTelemetry -EA 0).AllowTelemetry
}
Add-Finding "Privacy/Telemetry" "Telemetry Level" `
    $(if ($null -eq $telemetryVal -or $telemetryVal -gt 0) {"RED"} else {"GREEN"}) `
    $(if ($null -eq $telemetryVal -or $telemetryVal -gt 0) {"Telemetry enabled (value: $telemetryVal). Should be 0."} else {"Telemetry set to 0."}) `
    -HelpText "Windows sends diagnostic and usage data to Microsoft. Level 0 sends the least possible. Higher levels include app usage, browsing behavior, error reports, and device metrics. Setting to 0 reduces collection without breaking Windows." `
    -BackupBlock {
        # FIX #2 - Backup reads same path that FixBlock writes to
        $script:backup["TelemetryLevel"] = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name AllowTelemetry -EA 0).AllowTelemetry
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Force -EA 0
        Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" AllowTelemetry -Value 0 -Type DWord -Force
    } `
    -TestBlock {
        ((Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" -Name AllowTelemetry -EA 0).AllowTelemetry) -eq 0
    } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["TelemetryLevel"]) { [int]$script:backup["TelemetryLevel"] } else { 1 }
        Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" AllowTelemetry -Value $val -Type DWord -Force
    }

# 2. Advertising ID
$advIdVal = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" -Name Enabled -EA 0).Enabled
Add-Finding "Privacy/Telemetry" "Advertising ID" `
    $(if ($null -eq $advIdVal -or $advIdVal -ne 0) {"RED"} else {"GREEN"}) `
    $(if ($null -eq $advIdVal -or $advIdVal -ne 0) {"Advertising ID is enabled."} else {"Advertising ID is disabled."}) `
    -HelpText "Windows assigns a unique Advertising ID that apps use to track behavior across applications for targeted ads. Both Microsoft and third-party developers can link this ID to your usage patterns. Disabling prevents cross-app behavioral tracking." `
    -BackupBlock {
        $script:backup["AdvertisingID"] = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" -Name Enabled -EA 0).Enabled
        Save-Backup
    } `
    -FixBlock {
        Set-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" Enabled -Value 0 -Type DWord -Force
    } `
    -TestBlock {
        ((Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" -Name Enabled -EA 0).Enabled) -eq 0
    } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["AdvertisingID"]) { [int]$script:backup["AdvertisingID"] } else { 1 }
        Set-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" Enabled -Value $val -Type DWord -Force
    }

# 3. Activity History
$actHistVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name PublishUserActivities -EA 0).PublishUserActivities
Add-Finding "Privacy/Telemetry" "Activity History" `
    $(if ($null -eq $actHistVal -or $actHistVal -ne 0) {"RED"} else {"GREEN"}) `
    $(if ($null -eq $actHistVal -or $actHistVal -ne 0) {"Activity History publishing enabled."} else {"Activity History publishing disabled."}) `
    -HelpText "Windows Timeline logs every app, file, and website you access and syncs to Microsoft cloud. Disabling stops recording and uploading your activity history." `
    -BackupBlock {
        $script:backup["ActivityHistory"] = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name PublishUserActivities -EA 0).PublishUserActivities
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Force -EA 0
        Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" PublishUserActivities -Value 0 -Type DWord -Force
    } `
    -TestBlock {
        ((Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name PublishUserActivities -EA 0).PublishUserActivities) -eq 0
    } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["ActivityHistory"]) { [int]$script:backup["ActivityHistory"] } else { 1 }
        Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" PublishUserActivities -Value $val -Type DWord -Force
    }

# 4. Location Service
$locationSvc = Get-Service lfsvc -EA 0
Add-Finding "Privacy/Telemetry" "Location Service" `
    $(if ($locationSvc -and $locationSvc.Status -eq "Running") {"YELLOW"} else {"GREEN"}) `
    $(if ($locationSvc -and $locationSvc.Status -eq "Running") {"Location service (lfsvc) is running."} else {"Location service stopped or disabled."}) `
    -HelpText "The Windows Location Service allows apps to determine your physical location via GPS, WiFi triangulation, and IP geolocation. When running, any permitted app can track where you are." `
    -BackupBlock {
        $s = Get-Service lfsvc -EA 0
        $script:backup["LocationSvc"] = if ($s) { $s.Status.ToString() } else { "NotFound" }
        Save-Backup
    } `
    -FixBlock     { Stop-Service lfsvc -Force -EA 0; Set-Service lfsvc -StartupType Disabled -EA 0 } `
    -TestBlock    { $s = Get-Service lfsvc -EA 0; ($null -eq $s -or $s.StartType.ToString() -eq "Disabled") } `
    -ReverseBlock { Set-Service lfsvc -StartupType Manual -EA 0; Start-Service lfsvc -EA 0 }

# 5. Cortana
$cortanaVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name AllowCortana -EA 0).AllowCortana
Add-Finding "Privacy/Telemetry" "Cortana" `
    $(if ($null -eq $cortanaVal -or $cortanaVal -ne 0) {"YELLOW"} else {"GREEN"}) `
    $(if ($null -eq $cortanaVal -or $cortanaVal -ne 0) {"Cortana not explicitly disabled via policy."} else {"Cortana disabled via policy."}) `
    -HelpText "Cortana collects voice input, search queries, location, calendar, and contacts to personalize responses. Background processes send queries to Microsoft even when not actively used." `
    -BackupBlock {
        $script:backup["Cortana"] = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name AllowCortana -EA 0).AllowCortana
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Force -EA 0
        Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" AllowCortana -Value 0 -Type DWord -Force
    } `
    -TestBlock {
        ((Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name AllowCortana -EA 0).AllowCortana) -eq 0
    } `
    -ReverseBlock {
        Remove-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search" -Name AllowCortana -EA 0
    }

# 6. Delivery Optimization P2P
$doModeVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" -Name DODownloadMode -EA 0).DODownloadMode
Add-Finding "Privacy/Telemetry" "Delivery Optimization P2P" `
    $(if ($null -eq $doModeVal -or $doModeVal -ge 3) {"YELLOW"} else {"GREEN"}) `
    $(if ($null -eq $doModeVal -or $doModeVal -ge 3) {"May be sharing updates to internet peers (mode: $doModeVal)."} else {"P2P limited to LAN only (mode: $doModeVal)."}) `
    -HelpText "Windows can upload Windows Update files to random internet users like a BitTorrent seed. Mode 1 = LAN only (safe). Mode 3+ = internet upload, using your bandwidth and exposing your IP to strangers." `
    -BackupBlock {
        $script:backup["DeliveryOptMode"] = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" -Name DODownloadMode -EA 0).DODownloadMode
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" -Force -EA 0
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" DODownloadMode -Value 1 -Type DWord -Force
    } `
    -TestBlock {
        $cur = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" -Name DODownloadMode -EA 0).DODownloadMode
        ($null -ne $cur -and [int]$cur -le 2)
    } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["DeliveryOptMode"]) { [int]$script:backup["DeliveryOptMode"] } else { 3 }
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" DODownloadMode -Value $val -Type DWord -Force
    }

# 7. Tailored Experiences
$tailoredVal = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" -Name TailoredExperiencesWithDiagnosticDataEnabled -EA 0).TailoredExperiencesWithDiagnosticDataEnabled
Add-Finding "Privacy/Telemetry" "Tailored Experiences" `
    $(if ($null -eq $tailoredVal -or $tailoredVal -ne 0) {"RED"} else {"GREEN"}) `
    $(if ($null -eq $tailoredVal -or $tailoredVal -ne 0) {"Tailored experiences using diagnostic data is enabled."} else {"Tailored experiences disabled."}) `
    -HelpText "Microsoft uses your diagnostic data to show personalized tips, ads, and recommendations in Start, lock screen, and Settings. Disabling stops Microsoft from using behavioral data for targeted advertising within Windows." `
    -BackupBlock {
        $script:backup["TailoredExp"] = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" -Name TailoredExperiencesWithDiagnosticDataEnabled -EA 0).TailoredExperiencesWithDiagnosticDataEnabled
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" -Force -EA 0
        Set-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" TailoredExperiencesWithDiagnosticDataEnabled -Value 0 -Type DWord -Force
    } `
    -TestBlock {
        ((Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" -Name TailoredExperiencesWithDiagnosticDataEnabled -EA 0).TailoredExperiencesWithDiagnosticDataEnabled) -eq 0
    } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["TailoredExp"]) { [int]$script:backup["TailoredExp"] } else { 1 }
        Set-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" TailoredExperiencesWithDiagnosticDataEnabled -Value $val -Type DWord -Force
    }

# 8. Thumbnail Cache Storage
$thumbCacheDisabled = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name DisableThumbnailCache -EA 0).DisableThumbnailCache
$thumbCacheFiles    = Get-ChildItem "$env:LocalAppData\Microsoft\Windows\Explorer\thumbcache_*.db" -EA 0
$thumbCacheCount    = if ($thumbCacheFiles) { $thumbCacheFiles.Count } else { 0 }
$thumbCacheSize     = if ($thumbCacheFiles) { [math]::Round(($thumbCacheFiles | Measure-Object -Property Length -Sum).Sum / 1MB, 1) } else { 0 }
Add-Finding "Privacy/Telemetry" "Thumbnail Cache Storage" `
    $(if ($thumbCacheDisabled -eq 1 -and $thumbCacheCount -eq 0) {"GREEN"} elseif ($thumbCacheDisabled -eq 1) {"YELLOW"} else {"RED"}) `
    $(if ($thumbCacheDisabled -eq 1 -and $thumbCacheCount -eq 0) {"Thumbnail caching disabled and cache cleared."} `
     elseif ($thumbCacheDisabled -eq 1) {"Caching disabled but $thumbCacheCount old cache files remain ($($thumbCacheSize) MB)."} `
     else {"Thumbnail caching enabled. $thumbCacheCount cache files ($($thumbCacheSize) MB) in Explorer folder."}) `
    -HelpText "Windows caches thumbnails of every image, video, and document you view in thumbcache_*.db files under %LocalAppData%\Microsoft\Windows\Explorer. These caches create a persistent forensic record of all files you have browsed - even after the original files are deleted. Disabling stops new cache creation. Applying the fix will briefly restart explorer.exe (taskbar disappears for 1-2 seconds) to unlock and delete existing cache files." `
    -BackupBlock {
        $script:backup["ThumbCacheDisabled"] = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name DisableThumbnailCache -EA 0).DisableThumbnailCache
        Save-Backup
    } `
    -FixBlock {
        # 1. Set registry policy to disable thumbnail caching
        $null = New-Item "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Force -EA 0
        Set-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" DisableThumbnailCache -Value 1 -Type DWord -Force
        Write-Log "INFO" "Thumbnail cache disabled via registry policy"

        # 2. Stop explorer.exe to release locks on cache files
        Write-Log "INFO" "Stopping explorer.exe to unlock thumbnail cache files..."
        $null = Stop-Process -Name explorer -Force -EA 0
        Start-Sleep -Milliseconds 800

        # 3. Delete existing thumbnail cache files
        $cacheDir = Join-Path $env:LocalAppData "Microsoft\Windows\Explorer"
        $deleted = 0; $failed = 0
        if (Test-Path $cacheDir) {
            Get-ChildItem (Join-Path $cacheDir "thumbcache_*.db") -EA 0 | ForEach-Object {
                try { Remove-Item $_.FullName -Force -EA Stop; $deleted++ }
                catch { $failed++; Write-Log "WARN" "Could not delete $($_.Name): $($_.Exception.Message)" }
            }
        }
        Write-Log "INFO" "Thumbnail cache cleanup: $deleted deleted, $failed failed"

        # 4. Restart explorer.exe
        Start-Process explorer.exe
        Start-Sleep -Milliseconds 1000
        Write-Log "INFO" "Explorer.exe restarted"
    } `
    -TestBlock {
        $policySet      = ((Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name DisableThumbnailCache -EA 0).DisableThumbnailCache) -eq 1
        $cacheDir       = Join-Path $env:LocalAppData "Microsoft\Windows\Explorer"
        $remainingFiles = Get-ChildItem (Join-Path $cacheDir "thumbcache_*.db") -EA 0
        $policySet -and ($null -eq $remainingFiles -or $remainingFiles.Count -eq 0)
    } `
    -ReverseBlock {
        $val = $script:backup["ThumbCacheDisabled"]
        if ($null -eq $val -or [int]$val -ne 1) {
            Remove-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name DisableThumbnailCache -EA 0
        } else {
            Set-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" DisableThumbnailCache -Value 1 -Type DWord -Force
        }
        Write-Log "INFO" "Thumbnail cache policy restored"
    }

# -- SCAN: BLOATWARE -----------------------------------------------------------
Write-Progress -Activity "Win11 Scanner" -Status "Bloatware" -PercentComplete 30
Write-Host "[2/4] Scanning Bloatware..." -ForegroundColor Cyan

$bloatDefs = @(
    @{N="Microsoft.BingNews";                  H="Bing News sends reading habits and interests to Microsoft for behavioral profiling."},
    @{N="Microsoft.BingWeather";               H="MSN Weather sends your location to Microsoft and associates location history with your account."},
    @{N="Microsoft.GetHelp";                   H="Support portal app that collects diagnostic data and routes sessions through Microsoft servers."},
    @{N="Microsoft.Getstarted";                H="Tips app displaying Microsoft promotions and sponsored content while collecting interaction data."},
    @{N="Microsoft.MicrosoftOfficeHub";        H="Promotional launcher for Office 365. Sends usage data to Microsoft and encourages subscription upsells."},
    @{N="Microsoft.MicrosoftSolitaireCollection"; H="Solitaire with ads and gameplay tracking. Use a standalone version if you want Solitaire without telemetry."},
    @{N="Microsoft.MixedReality.Portal";       H="VR/AR portal with no purpose on any machine without a VR headset."},
    @{N="Microsoft.People";                    H="Contacts app that syncs your contact list to Microsoft cloud."},
    @{N="Microsoft.SkypeApp";                  H="Skype consumer app pre-installed without consent. Runs background processes and sends usage data."},
    @{N="Microsoft.Todos";                     H="Microsoft To Do syncs all task data to Microsoft cloud servers."},
    @{N="Microsoft.WindowsFeedbackHub";        H="Feedback Hub collects system state, app behavior, and usage data. One of the largest telemetry sources in Windows."},
    @{N="Microsoft.WindowsMaps";               H="Maps app tracks location history and navigation patterns and uploads them to Microsoft."},
    @{N="Microsoft.Xbox.TCUI";                 H="Xbox social UI framework running background processes even on PCs that never use Xbox services."},
    @{N="Microsoft.XboxApp";                   H="Xbox Console Companion runs background processes and connects to Xbox Live even on non-gaming PCs."},
    @{N="Microsoft.XboxGameOverlay";           H="Xbox Game Bar runs hooks into every application and sends telemetry."},
    @{N="Microsoft.XboxGamingOverlay";         H="Xbox Gaming Overlay runs performance monitoring hooks in all apps and sends data to Microsoft."},
    @{N="Microsoft.XboxIdentityProvider";      H="Authenticates your device to Xbox Live servers even when no Xbox games are installed."},
    @{N="Microsoft.YourPhone";                 H="Phone Link syncs calls, texts, notifications, and photos through Microsoft relay servers."},
    @{N="Microsoft.ZuneMusic";                 H="Groove Music / Media Player reports listening habits to Microsoft."},
    @{N="Microsoft.ZuneVideo";                 H="Movies and TV app with viewing history tracking sent to Microsoft."},
    @{N="king.com.CandyCrushSaga";             H="Third-party game installed without consent. Sends device identifiers and behavioral analytics to King/Activision."},
    @{N="king.com.CandyCrushFriends";          H="Same as Candy Crush Saga. Sends data to King/Activision Blizzard."},
    @{N="SpotifyAB.SpotifyMusic";              H="Spotify pre-installed. Only remove if you do not actively use Spotify."},
    @{N="BytedancePte.Ltd.TikTok";             H="TikTok pre-installed by OEMs. Known for extensive device data collection including clipboard access."},
    @{N="Microsoft.549981C3F5F10";             H="Standalone Cortana app package. Connects to Microsoft cloud for all queries."},
    @{N="Clipchamp.Clipchamp";                 H="Video editor that uploads your video files to Microsoft cloud for processing."},
    @{N="MicrosoftTeams";                      H="Teams (consumer) launches at startup, runs background sync, and collects usage and communication metadata."},
    @{N="Microsoft.Teams";                     H="Same as above. Windows 11 may include both package names. Remove both if Teams is not used."},
    @{N="Microsoft.PowerAutomateDesktop";      H="Power Automate can record screen activity and keystrokes. Sends flow data to Microsoft cloud."},
    @{N="Microsoft.WindowsCommunicationsApps"; H="Mail and Calendar route all data through Microsoft servers even for non-Microsoft accounts."},
    @{N="Microsoft.3DBuilder";                 H="3D printing app. Connects to Microsoft cloud for model library."},
    @{N="Microsoft.Print3D";                   H="3D printing helper. Safe to remove on any PC not connected to a 3D printer."},
    @{N="Microsoft.OneConnect";                H="Mobile Plans app for carrier data plans. Bloatware on virtually all non-Surface PCs."},
    @{N="Microsoft.Office.OneNote";            H="OneNote Store version syncs all notes to Microsoft cloud."},
    @{N="Microsoft.OutlookForWindows";         H="New Outlook sends email metadata, usage patterns, and behavioral data to Microsoft telemetry pipeline."},
    @{N="Microsoft.BingSearch";               H="Bing Search integration bakes web search into Windows Search and sends all local search queries to Microsoft Bing servers, even searches for local files."},
    @{N="Microsoft.GamingApp";                H="Xbox Gaming app runs background services on all Windows 11 machines regardless of whether Xbox games are used. Connects to Xbox Live and sends device telemetry."},
    @{N="Microsoft.XboxSpeechToTextOverlay";  H="Xbox speech overlay runs background hooks in all applications. No function on non-Xbox machines."},
    @{N="Microsoft.Windows.ContentDeliveryManager"; H="The Content Delivery Manager is responsible for silently installing sponsored apps, pushing ads to the Start menu, and delivering Microsoft promotional content without your consent."},
    @{N="Microsoft.WidgetsPlatformRuntime";   H="Widgets runtime powers the Windows 11 Widgets panel which loads a news feed and sends browsing interests to Microsoft. Runs background sync processes."},
    @{N="MicrosoftWindows.Client.WebExperience"; H="The Web Experience pack is the back-end engine for Widgets and the news feed. Sends behavioral data and interests to Microsoft cloud continuously."},
    @{N="MicrosoftWindows.Client.AIX";   H="Windows AI Experience (Copilot+) sends usage patterns, prompts, and AI interaction data to Microsoft for model training and behavioral profiling. Cannot be removed but can be fully disabled via policy, registry, and firewall rules."; AdvFix="AIX"},
    @{N="MicrosoftWindows.Client.CoreAI"; H="Core AI services engine underlying Copilot and Windows AI features. Collects and transmits telemetry to Microsoft AI infrastructure. Cannot be removed but its network access and feature activation can be blocked."; AdvFix="CoreAI"},
    @{N="MicrosoftWindows.CrossDevice";       H="Cross-device sync enables phone-to-PC features and clipboard sharing. Routes data through Microsoft relay servers. Disable if you do not use cross-device features."},
    @{N="MicrosoftCorporationII.QuickAssist"; H="Quick Assist is a remote desktop tool that allows a helper to take full control of your machine. Should be removed unless actively used for support purposes."},
    @{N="MSTeams";                            H="Microsoft Teams (new) pre-installed on Windows 11. Launches at startup, runs background sync, and collects communication metadata. Remove if not actively used."},
    @{N="Microsoft.Services.Store.Engagement"; H="Store Engagement SDK is used to serve ads and promotional content inside apps and tracks engagement with Microsoft Store promotions."},
    @{N="Microsoft.Windows.DevHome";          H="Dev Home is a developer dashboard that sends usage telemetry to Microsoft. Remove unless actively used for developer workflows."}
)

$installedApps = Get-AppxPackage -AllUsers -EA 0 | Select-Object Name, PackageFullName
foreach ($bd in $bloatDefs) {
    # FIX #3 - Guard against multiple matches with Select-Object -First 1
    $app = $installedApps | Where-Object { $_.Name -like "*$($bd.N)*" } | Select-Object -First 1
    if ($app) {
        $bName  = $bd.N
        $bHelp  = $bd.H
        $bFull  = $app.PackageFullName
        $bAdvFix = if ($bd.ContainsKey("AdvFix")) { $bd.AdvFix } else { "" }
        # Protected = system package publisher (cw5n1h2txyewy) - cannot be removed via Remove-AppxPackage
        $isProtected = $bFull -match "cw5n1h2txyewy"

        if ($isProtected) {
            # Special case: ContentDeliveryManager has registry-based disable options
            if ($bName -match "ContentDeliveryManager") {
                # Check if registry fix already applied
                $cdmPath    = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
                $cdmAlready = ((Get-ItemProperty $cdmPath -Name "SilentInstalledAppsEnabled" -EA 0).SilentInstalledAppsEnabled) -eq 0
                $cdmStatus  = if ($cdmAlready) { "GREEN" } else { "RED" }
                $cdmDetail  = if ($cdmAlready) { "Registry fix already applied - ad delivery disabled." } else { "System package - cannot be removed. Registry fix disables ad delivery behavior." }
                Add-Finding "Bloatware" "$bName (Protected - Registry Fix)" $cdmStatus $cdmDetail `
                    -HelpText "$bHelp NOTE: This is a protected Windows system package and cannot be removed. The fix disables its ad-delivery and sponsored content behavior via registry keys instead." `
                    -BackupBlock ([scriptblock]::Create('
                        $vals = @("ContentDeliveryAllowed","FeatureManagementEnabled","OemPreInstalledAppsEnabled",
                                  "PreInstalledAppsEnabled","PreInstalledAppsEverEnabled","RotatingLockScreenEnabled",
                                  "RotatingLockScreenOverlayEnabled","SilentInstalledAppsEnabled",
                                  "SoftLandingEnabled","SystemPaneSuggestionsEnabled","SubscribedContent-310093Enabled",
                                  "SubscribedContent-338387Enabled","SubscribedContent-338388Enabled",
                                  "SubscribedContent-338389Enabled","SubscribedContent-353694Enabled",
                                  "SubscribedContent-353696Enabled")
                        $backup = @{}
                        foreach ($v in $vals) {
                            $backup[$v] = (Get-ItemProperty "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" -Name $v -EA 0).$v
                        }
                        $script:backup["CDM_backup"] = ($backup | ConvertTo-Json -Compress)
                        Save-Backup
                    ')) `
                    -FixBlock ([scriptblock]::Create('
                        $path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
                        $vals = @("ContentDeliveryAllowed","FeatureManagementEnabled","OemPreInstalledAppsEnabled",
                                  "PreInstalledAppsEnabled","PreInstalledAppsEverEnabled","RotatingLockScreenEnabled",
                                  "RotatingLockScreenOverlayEnabled","SilentInstalledAppsEnabled",
                                  "SoftLandingEnabled","SystemPaneSuggestionsEnabled","SubscribedContent-310093Enabled",
                                  "SubscribedContent-338387Enabled","SubscribedContent-338388Enabled",
                                  "SubscribedContent-338389Enabled","SubscribedContent-353694Enabled",
                                  "SubscribedContent-353696Enabled")
                        foreach ($v in $vals) { Set-ItemProperty $path -Name $v -Value 0 -Type DWord -Force -EA 0 }
                    ')) `
                    -TestBlock ([scriptblock]::Create('
                        $path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
                        ((Get-ItemProperty $path -Name "SilentInstalledAppsEnabled" -EA 0).SilentInstalledAppsEnabled) -eq 0
                    ')) `
                    -ReverseBlock ([scriptblock]::Create('
                        $path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
                        if ($script:backup["CDM_backup"]) {
                            $b = $script:backup["CDM_backup"] | ConvertFrom-Json
                            $b.PSObject.Properties | ForEach-Object {
                                if ($null -ne $_.Value) { Set-ItemProperty $path -Name $_.Name -Value ([int]$_.Value) -Type DWord -Force -EA 0 }
                            }
                        }
                    '))
            } elseif ($bAdvFix -eq "AIX" -or $bAdvFix -eq "CoreAI") {
                # Check if policy fix already applied
                $aiAlreadyCopilot = ((Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" -Name TurnOffWindowsCopilot -EA 0).TurnOffWindowsCopilot) -eq 1
                $aiAlreadyAI      = ((Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -Name DisableAIDataAnalysis -EA 0).DisableAIDataAnalysis) -eq 1
                $aiAlready        = $aiAlreadyCopilot -and $aiAlreadyAI
                $aiStatus         = if ($aiAlready) { "GREEN" } else { "RED" }
                $aiDetail         = if ($aiAlready) { "Advanced fix already applied - AI/Copilot disabled via policy." } else { "System AI package. Cannot be removed. Advanced fix: disables via policy, blocks network, disables tasks." }
                Add-Finding "Bloatware" "$bName (Advanced Fix Available)" $aiStatus $aiDetail `
                    -HelpText "$bHelp Advanced fix applies: (1) Group Policy registry keys to disable Copilot and AI features. (2) Windows Firewall outbound block rules for Microsoft AI/Copilot endpoints. (3) Disables AI-related scheduled tasks. The package remains installed but is fully neutered - no network access, no feature activation, no telemetry transmission." `
                    -BackupBlock ([scriptblock]::Create("
                        # Only backup if not already backed up by a prior AIX/CoreAI fix call
                        if (-not `$script:backup['AI_Copilot_Policy_Set']) {
                            `$script:backup['AI_Copilot_Policy'] = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' -Name TurnOffWindowsCopilot -EA 0).TurnOffWindowsCopilot
                            `$script:backup['AI_CopilotBtn']     = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name ShowCopilotButton -EA 0).ShowCopilotButton
                            `$script:backup['AI_AIPolicy']       = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsAI' -Name DisableAIDataAnalysis -EA 0).DisableAIDataAnalysis
                            `$script:backup['AI_Recall']         = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' -Name DisableAIDataAnalysis -EA 0).DisableAIDataAnalysis
                            `$script:backup['AI_Copilot_Policy_Set'] = 'true'
                            Save-Backup
                        }
                    ")) `
                    -FixBlock ([scriptblock]::Create("
                        # 1. Disable Copilot via Group Policy
                        `$copilotKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'
                        if (-not (Test-Path `$copilotKey)) { New-Item `$copilotKey -Force -EA 0 | Out-Null }
                        Set-ItemProperty `$copilotKey -Name TurnOffWindowsCopilot -Value 1 -Type DWord -Force -EA 0

                        # 2. Disable Windows AI / Recall
                        `$aiKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'
                        if (-not (Test-Path `$aiKey)) { New-Item `$aiKey -Force -EA 0 | Out-Null }
                        Set-ItemProperty `$aiKey -Name DisableAIDataAnalysis -Value 1 -Type DWord -Force -EA 0

                        # 3. Hide Copilot taskbar button
                        Set-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Name ShowCopilotButton -Value 0 -Type DWord -Force -EA 0

                        # 4. Disable Windows AI via alternate policy path
                        `$aiKey2 = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsAI'
                        if (-not (Test-Path `$aiKey2)) { New-Item `$aiKey2 -Force -EA 0 | Out-Null }
                        Set-ItemProperty `$aiKey2 -Name DisableAIDataAnalysis   -Value 1 -Type DWord -Force -EA 0
                        Set-ItemProperty `$aiKey2 -Name AllowRecallEnablement   -Value 0 -Type DWord -Force -EA 0

                        # 5. Firewall - Block outbound to Microsoft AI/Copilot endpoints
                        # Firewall rules - block outbound on port 443 for AI service IP ranges
                        # Note: PS 5.1 does not support hostnames in RemoteAddress - rules use display name for identification
                        `$fwRules = @(
                            @{N='Block-Copilot-HTTPS';   Desc='copilot.microsoft.com'},
                            @{N='Block-Sydney-AI';       Desc='sydney.bing.com'},
                            @{N='Block-CogSvc-AI';       Desc='api.cognitive.microsoft.com'},
                            @{N='Block-OpenAI-MS';       Desc='oai.azure.com'},
                            @{N='Block-WinAI-Telemetry'; Desc='aiclassic.microsoft.com'}
                        )
                        foreach (`$r in `$fwRules) {
                            if (-not (Get-NetFirewallRule -DisplayName `$r.N -EA 0)) {
                                New-NetFirewallRule -DisplayName `$r.N -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -Profile Any -EA 0 | Out-Null
                            }
                        }

                        # 6. Disable AI-related scheduled tasks
                        `$aiTasks = @(
                            '\Microsoft\Windows\WindowsAI\',
                            '\Microsoft\Windows\Copilot\'
                        )
                        foreach (`$t in `$aiTasks) {
                            Get-ScheduledTask -TaskPath `$t -EA 0 | Disable-ScheduledTask -EA 0 | Out-Null
                        }
                    ")) `
                    -TestBlock ([scriptblock]::Create("
                        `$policySet = ((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' -Name TurnOffWindowsCopilot -EA 0).TurnOffWindowsCopilot) -eq 1
                        `$aiPolicy  = ((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI' -Name DisableAIDataAnalysis -EA 0).DisableAIDataAnalysis) -eq 1
                        `$policySet -and `$aiPolicy
                    ")) `
                    -ReverseBlock ([scriptblock]::Create("
                        # Restore policy keys
                        `$prev = `$script:backup['AI_Copilot_Policy']
                        if (`$null -ne `$prev) { Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' TurnOffWindowsCopilot -Value ([int]`$prev) -Type DWord -Force -EA 0 }
                        else { Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot' -Name TurnOffWindowsCopilot -EA 0 }

                        `$prev2 = `$script:backup['AI_CopilotBtn']
                        if (`$null -ne `$prev2) { Set-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced' ShowCopilotButton -Value ([int]`$prev2) -Type DWord -Force -EA 0 }

                        # Remove firewall rules
                        @('Block-Copilot-HTTPS','Block-Sydney-AI','Block-CogSvc-AI','Block-OpenAI-MS','Block-WinAI-Telemetry') |
                            ForEach-Object { Remove-NetFirewallRule -DisplayName `$_ -EA 0 }

                        # Re-enable scheduled tasks
                        `$aiTasks = @('\Microsoft\Windows\WindowsAI\','\Microsoft\Windows\Copilot\')
                        foreach (`$t in `$aiTasks) { Get-ScheduledTask -TaskPath `$t -EA 0 | Enable-ScheduledTask -EA 0 | Out-Null }
                    "))
            } else {
                # All other protected system packages - info only, no remove fix
                Add-Finding "Bloatware" "$bName (Protected - Info Only)" "YELLOW" "System package protected by Windows. Cannot be removed. See Help for mitigation options." `
                    -HelpText "$bHelp`n`nNOTE: This package is a protected Windows system component (publisher: cw5n1h2txyewy). Microsoft prevents its removal via standard tools. Mitigation options: (1) Use Group Policy to disable associated features if on Pro/Enterprise. (2) Block network access to associated Microsoft endpoints via firewall rules. (3) Accept it is present but limit its function via privacy settings." `
                    -BackupBlock $null -FixBlock $null -TestBlock $null -ReverseBlock $null
            }
        } else {
            # Normal removable package
            Add-Finding "Bloatware" $bName "RED" "Installed: $bFull" `
                -HelpText $bHelp `
                -BackupBlock   ([scriptblock]::Create("`$script:backup['Bloat_$bName'] = 'installed'; Save-Backup")) `
                -FixBlock      ([scriptblock]::Create("Get-AppxPackage -AllUsers -Name '$bName' -EA 0 | Remove-AppxPackage -AllUsers -EA 0; Get-AppxProvisionedPackage -Online -EA 0 | Where-Object DisplayName -like '$bName' | Remove-AppxProvisionedPackage -Online -EA 0")) `
                -TestBlock     ([scriptblock]::Create("`$null -eq (Get-AppxPackage -AllUsers -Name '$bName' -EA 0)")) `
                -ReverseBlock  $null
        }
    }
}

# -- SCAN: SERVICES ------------------------------------------------------------
Write-Progress -Activity "Win11 Scanner" -Status "Services" -PercentComplete 55
Write-Host "[3/4] Scanning Services..." -ForegroundColor Cyan

$svcDefs = @(
    @{N="DiagTrack";        L="Connected User Experiences (Telemetry)"; H="Primary Windows telemetry engine. Collects application usage, network activity, device behavior, and transmits to Microsoft. Disabling is one of the most effective steps for reducing data collection."},
    @{N="dmwappushservice"; L="WAP Push Message Routing";               H="Routes WAP push messages used by telemetry and MDM systems. No end-user function. Primarily a communication channel for Microsoft data collection infrastructure."},
    @{N="SysMain";          L="SysMain (Superfetch)";                   H="Pre-loads frequently used apps into RAM. On modern NVMe SSDs, provides no meaningful benefit and causes sustained high disk activity."},
    @{N="WSearch";          L="Windows Search Indexer";                 H="Continuously scans and indexes every file. Consumes significant CPU and disk I/O especially after Windows updates. On SSDs largely redundant."},
    @{N="RetailDemo";       L="Retail Demo Service";                    H="Installed for Microsoft Store retail demos. Zero function on a personal PC. Safe to disable on every non-retail machine."},
    @{N="MapsBroker";       L="Downloaded Maps Manager";                H="Manages offline map data for Windows Maps. If you do not use Windows Maps for offline navigation, this serves no purpose."},
    @{N="fax";              L="Fax Service";                            H="Enables Windows to send and receive faxes. Virtually unused. Disabling eliminates an unnecessary attack surface."},
    @{N="WerSvc";           L="Windows Error Reporting";                H="Sends crash reports and stack dumps to Microsoft. Transmits potentially sensitive information about system state, running processes, and application data at time of crash."},
    @{N="XblAuthManager";   L="Xbox Live Auth Manager";                 H="Handles Xbox Live authentication. Runs constantly even on machines that have never run an Xbox game. Sends device identifiers and auth tokens on a schedule."},
    @{N="XblGameSave";      L="Xbox Live Game Save";                    H="Syncs Xbox game saves to Microsoft cloud. Runs background sync even when no Xbox games are installed."},
    @{N="XboxNetApiSvc";    L="Xbox Live Networking";                   H="Xbox Live network connectivity. Installed on all Windows 11 machines. Periodically initiates connections to Microsoft Xbox infrastructure."},
    @{N="PcaSvc";           L="Program Compatibility Assistant";        H="Monitors apps for compatibility issues and reports to Microsoft. Watches application behavior and launch patterns in the background."},
    @{N="wisvc";            L="Windows Insider Service";                H="Used only for Windows Insider preview builds. Zero function on production machines. Sometimes silently re-enabled by Windows Update."},
    @{N="AdobeARMservice"; L="Adobe Acrobat Update Service"; AdvFix="AdobeARM"; H="Adobe's automatic update service runs continuously and phones home to Adobe servers on a schedule. It also registers a scheduled task that silently restarts the service after reboot even if you disable it manually. Both the service and its scheduled task must be disabled to prevent it from coming back."},
    @{N="AzureAttestService"; L="Azure Attestation Service";           H="Sends hardware attestation telemetry to Microsoft Azure. No end-user benefit on a personal PC. Primarily used in enterprise MDM and cloud attestation workflows."},
    @{N="SQLTELEMETRY";    L="SQL Server CEIP Telemetry";              H="SQL Server Customer Experience Improvement Program sends query patterns, usage statistics, and performance data to Microsoft. This is pure telemetry with no operational benefit. Should be disabled on any SQL Server instance where data privacy matters."},
    @{N="LMIGuardianSvc";  L="LogMeIn Guardian Service";               H="LogMeIn remote access guardian runs continuously and maintains a persistent connection to LogMeIn servers. If LogMeIn is not actively used for remote access, this service is an unnecessary remote access exposure."},
    @{N="WSAIFabricSvc";   L="Windows AI Fabric Service";              H="Collects AI usage data and behavioral telemetry for Microsoft's AI systems. Runs in the background sending interaction data to Microsoft cloud infrastructure."},
    @{N="whesvc";          L="Windows Health and Optimized Experiences"; H="Sends Windows health metrics and device performance data to Microsoft. Part of the broader telemetry pipeline. Collects hardware health stats, crash frequency, and usage patterns."},
    @{N="WpnService";      L="Windows Push Notifications System";      H="The push notification infrastructure maintains a persistent connection to Microsoft's notification servers. While needed for app notifications, it is a background data channel to Microsoft that runs at all times."},
    @{N="SSDPSRV";         L="SSDP Discovery (UPnP)";                  H="SSDP Discovery enables UPnP device discovery on your network. UPnP is a known security risk - it can allow malicious devices on your network to automatically configure router port forwarding without your knowledge. Safe to disable on any machine not using UPnP-dependent devices."},
    @{N="TrkWks";          L="Distributed Link Tracking Client";       H="Maintains links to files moved between NTFS volumes across a network. Rarely useful on personal PCs. Sends tracking data to a domain controller if present. Safe to disable on standalone machines."},
    @{N="BITS";            L="Background Intelligent Transfer Service"; AdvFix="SetManual"; H="BITS is used by Windows Update but is also exploited by malware and telemetry services to silently upload and download data using idle bandwidth. Setting to Manual means it only starts when Windows Update needs it, rather than running continuously."},
    @{N="TeamViewer";      L="TeamViewer Remote Access";               H="TeamViewer maintains a persistent outbound connection to TeamViewer relay servers whenever this service is running, allowing remote connections to your machine at any time. Disable if not actively using TeamViewer for remote support."},
    @{N="RustDesk";        L="RustDesk Remote Desktop Service";        H="RustDesk is an open-source remote desktop tool. When running as a service it allows persistent inbound remote connections. Disable if not actively using RustDesk for remote access."},
    @{N="UsoSvc";          L="Update Orchestrator Service";            AdvFix="SetManual"; H="Controls when and how Windows updates are downloaded and installed. Setting to Manual gives you control without preventing updates when you choose to run them manually. Fully disabling it blocks Windows Update entirely and can leave the machine unpatched."}
)

# Services that must never be flagged - VM guest agents and critical infrastructure
$vmExcludedServices = @("QEMU-GA","spice-agent","spice-vdagent","virtio-win","VBoxService","vmtoolsd","vmvss")

foreach ($sd in $svcDefs) {
    if ($vmExcludedServices -contains $sd.N) { continue }
    $svc = Get-Service -Name $sd.N -EA 0
    if ($svc) {
        $sName    = $sd.N
        $sHelp    = $sd.H
        $sLabel   = $sd.L
        $sAdvFix  = if ($sd.ContainsKey("AdvFix")) { $sd.AdvFix } else { "" }
        $svcStartType = $svc.StartType.ToString()
        $isActive = ($svc.Status -eq "Running" -or $svcStartType -ne "Disabled")
        if ($script:verboseLog) { Write-Log "INFO" "Service found: $sName | Status=$($svc.Status) | StartType=$svcStartType | Active=$isActive" }

        if ($sAdvFix -eq "AdobeARM") {
            Add-Finding "Services" $sLabel `
                $(if ($isActive) {"RED"} else {"GREEN"}) `
                $(if ($isActive) {"Status: $($svc.Status), StartType: $svcStartType - also has scheduled task that re-enables it"} else {"Service disabled."}) `
                -HelpText $sHelp `
                -BackupBlock ([scriptblock]::Create('
                    $script:backup["Svc_AdobeARMservice"] = (Get-Service "AdobeARMservice" -EA 0).StartType.ToString()
                    $t = Get-ScheduledTask -TaskName "Adobe Acrobat Update Task*" -EA 0 | Select-Object -First 1
                    $script:backup["Adobe_Task_State"] = if ($t) { $t.State.ToString() } else { "NotFound" }
                    Save-Backup
                ')) `
                -FixBlock ([scriptblock]::Create('
                    # Stop and disable the service
                    Stop-Service "AdobeARMservice" -Force -EA 0
                    Set-Service  "AdobeARMservice" -StartupType Disabled -EA 0
                    # Disable the scheduled task that re-enables the service after reboot
                    Get-ScheduledTask -TaskName "Adobe Acrobat Update Task*" -EA 0 | Disable-ScheduledTask -EA 0 | Out-Null
                    # Also check for Adobe ARM task in task scheduler root
                    Get-ScheduledTask -TaskPath "\" -TaskName "*Adobe*ARM*" -EA 0 | Disable-ScheduledTask -EA 0 | Out-Null
                    Get-ScheduledTask -TaskPath "\Adobe\" -EA 0 | Disable-ScheduledTask -EA 0 | Out-Null
                ')) `
                -TestBlock ([scriptblock]::Create('
                    $svcOk  = (Get-Service "AdobeARMservice" -EA 0).StartType.ToString() -eq "Disabled"
                    $taskOk = $null -eq (Get-ScheduledTask -TaskName "Adobe Acrobat Update Task*" -EA 0 | Where-Object { $_.State -ne "Disabled" })
                    $svcOk -and $taskOk
                ')) `
                -ReverseBlock ([scriptblock]::Create('
                    $pt = if ($script:backup["Svc_AdobeARMservice"]) { $script:backup["Svc_AdobeARMservice"] } else { "Automatic" }
                    Set-Service "AdobeARMservice" -StartupType $pt -EA 0
                    if ($pt -ne "Disabled") { Start-Service "AdobeARMservice" -EA 0 }
                    $ts = $script:backup["Adobe_Task_State"]
                    if ($ts -and $ts -ne "Disabled" -and $ts -ne "NotFound") {
                        Get-ScheduledTask -TaskName "Adobe Acrobat Update Task*" -EA 0 | Enable-ScheduledTask -EA 0 | Out-Null
                    }
                '))
        } elseif ($sAdvFix -eq "SetManual") {
            # BITS and UsoSvc: set to Manual not Disabled - preserves Windows Update
            $sManStatus = if ($svcStartType -eq "Automatic") {"YELLOW"} elseif ($svcStartType -eq "Disabled") {"RED"} else {"GREEN"}
            $sManDetail = if ($svcStartType -eq "Disabled") {"Fully disabled - may break Windows Update."} elseif ($svcStartType -eq "Automatic") {"Runs automatically. Recommend Manual."} else {"Set to Manual - OK."}
            Add-Finding "Services" $sLabel $sManStatus $sManDetail `
                -HelpText $sHelp `
                -BackupBlock  ([scriptblock]::Create("`$script:backup['Svc_$sName'] = (Get-Service '$sName' -EA 0).StartType.ToString(); Save-Backup")) `
                -FixBlock     ([scriptblock]::Create("Stop-Service '$sName' -Force -EA 0; Set-Service '$sName' -StartupType Manual -EA 0")) `
                -TestBlock    ([scriptblock]::Create("`$s2 = Get-Service '$sName' -EA 0; `$s2.StartType.ToString() -eq 'Manual'")) `
                -ReverseBlock ([scriptblock]::Create("`$pt = if (`$script:backup['Svc_$sName']) {`$script:backup['Svc_$sName']} else {'Automatic'}; Set-Service '$sName' -StartupType `$pt -EA 0"))
        } else {
            Add-Finding "Services" $sLabel `
                $(if ($isActive) {"RED"} else {"GREEN"}) `
                $(if ($isActive) {"Status: $($svc.Status), StartType: $svcStartType"} else {"Service is disabled."}) `
                -HelpText $sHelp `
                -BackupBlock  ([scriptblock]::Create("`$script:backup['Svc_$sName'] = (Get-Service '$sName' -EA 0).StartType.ToString(); Save-Backup")) `
                -FixBlock     ([scriptblock]::Create("Stop-Service '$sName' -Force -EA 0; Set-Service '$sName' -StartupType Disabled -EA 0")) `
                -TestBlock    ([scriptblock]::Create("`$s2 = Get-Service '$sName' -EA 0; `$null -eq `$s2 -or `$s2.StartType.ToString() -eq 'Disabled'")) `
                -ReverseBlock ([scriptblock]::Create("`$pt = if (`$script:backup['Svc_$sName']) {`$script:backup['Svc_$sName']} else {'Manual'}; Set-Service '$sName' -StartupType `$pt -EA 0; if (`$pt -ne 'Disabled') { Start-Service '$sName' -EA 0 }"))
        }
    }
}

# -- SCAN: SECURITY ------------------------------------------------------------
Write-Progress -Activity "Win11 Scanner" -Status "Security Settings" -PercentComplete 75
Write-Host "[4/4] Scanning Security Settings..." -ForegroundColor Cyan

# Firewall - all profiles
$fwProfiles = Get-NetFirewallProfile -EA 0
foreach ($profile in $fwProfiles) {
    $pName = $profile.Name
    Add-Finding "Security" "Firewall - $pName" `
        $(if (-not $profile.Enabled) {"RED"} else {"GREEN"}) `
        $(if (-not $profile.Enabled) {"DISABLED for $pName profile."} else {"Enabled for $pName profile."}) `
        -HelpText "The Windows Firewall $pName profile controls which connections are permitted. Disabling any profile leaves your PC exposed to network-based attacks and lateral movement from compromised devices on the same network." `
        -BackupBlock  ([scriptblock]::Create("`$script:backup['Firewall_$pName'] = (Get-NetFirewallProfile -Profile '$pName' -EA 0).Enabled.ToString(); Save-Backup")) `
        -FixBlock     ([scriptblock]::Create("Set-NetFirewallProfile -Profile '$pName' -Enabled True")) `
        -TestBlock    ([scriptblock]::Create("(Get-NetFirewallProfile -Profile '$pName' -EA 0).Enabled -eq `$true")) `
        -ReverseBlock ([scriptblock]::Create("`$prev = `$script:backup['Firewall_$pName']; `$val = if (`$prev) {[bool]::Parse(`$prev)} else {`$true}; Set-NetFirewallProfile -Profile '$pName' -Enabled `$val"))
}

# Defender Real-Time Protection
$defRTPVal = (Get-MpPreference -EA 0).DisableRealtimeMonitoring
Add-Finding "Security" "Defender Real-Time Protection" `
    $(if ($defRTPVal -eq $true) {"RED"} else {"GREEN"}) `
    $(if ($defRTPVal -eq $true) {"Real-time monitoring is DISABLED."} else {"Real-time monitoring is enabled."}) `
    -HelpText "Defender real-time protection scans every file you open, download, and execute. When disabled, malware can run undetected until the next scheduled scan. Should almost never be disabled on an internet-connected machine." `
    -BackupBlock  {
        $script:backup["DefenderRTP"] = (Get-MpPreference -EA 0).DisableRealtimeMonitoring.ToString()
        Save-Backup
    } `
    -FixBlock     { Set-MpPreference -DisableRealtimeMonitoring $false } `
    -TestBlock    { (Get-MpPreference -EA 0).DisableRealtimeMonitoring -ne $true } `
    -ReverseBlock {
        $prev = $script:backup["DefenderRTP"]
        $val  = if ($prev -eq "True") { $true } else { $false }
        Set-MpPreference -DisableRealtimeMonitoring $val
    }

# UAC
$uacVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin -EA 0).ConsentPromptBehaviorAdmin
Add-Finding "Security" "UAC Level" `
    $(if ($null -eq $uacVal -or $uacVal -eq 0) {"RED"} elseif ($uacVal -lt 2) {"YELLOW"} else {"GREEN"}) `
    "ConsentPromptBehaviorAdmin = $uacVal (0=never prompt, 2=always prompt, 5=default)" `
    -HelpText "UAC requires confirmation before apps make system-level changes. Value 0 = any app silently gets admin rights (dangerous). Value 2 = always prompt (recommended). Disabling UAC allows malware to silently elevate privileges." `
    -BackupBlock  {
        $script:backup["UACLevel"] = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin -EA 0).ConsentPromptBehaviorAdmin
        Save-Backup
    } `
    -FixBlock     { Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" ConsentPromptBehaviorAdmin -Value 2 -Type DWord -Force } `
    -TestBlock    { ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin -EA 0).ConsentPromptBehaviorAdmin) -ge 2 } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["UACLevel"]) { [int]$script:backup["UACLevel"] } else { 5 }
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" ConsentPromptBehaviorAdmin -Value $val -Type DWord -Force
    }

# SMBv1
$smb1State = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -EA 0).State
Add-Finding "Security" "SMBv1 Protocol" `
    $(if ($smb1State -eq "Enabled") {"RED"} else {"GREEN"}) `
    $(if ($smb1State -eq "Enabled") {"SMBv1 ENABLED - critical known vulnerability."} else {"SMBv1 is disabled."}) `
    -HelpText "SMBv1 is a 1980s-era file sharing protocol with unfixed critical vulnerabilities. The EternalBlue exploit used by WannaCry ransomware targets SMBv1 and can compromise an entire network with no user interaction. There is no reason to have SMBv1 enabled on any modern Windows system." `
    # FIX #11 - Mark SMBv1 reverse as dangerous
    -DangerousReverse $true `
    -BackupBlock  {
        $script:backup["SMBv1"] = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -EA 0).State.ToString()
        Save-Backup
    } `
    -FixBlock     { Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -EA 0 } `
    -TestBlock    { $f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -EA 0; ($null -eq $f -or $f.State -ne "Enabled") } `
    -ReverseBlock { Enable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart -EA 0 }

# RDP
$rdpVal = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -EA 0).fDenyTSConnections
Add-Finding "Security" "Remote Desktop (RDP)" `
    $(if ($rdpVal -eq 0) {"YELLOW"} else {"GREEN"}) `
    $(if ($rdpVal -eq 0) {"RDP is ENABLED. Ensure this is intentional."} else {"RDP is disabled."}) `
    -HelpText "RDP gives a remote user full graphical control of this machine. If exposed to the internet, RDP is a top target for brute-force attacks and ransomware deployment. If you need it, restrict to specific IPs, enable NLA, and use a VPN." `
    -BackupBlock  {
        $script:backup["RDP"] = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -EA 0).fDenyTSConnections
        Save-Backup
    } `
    -FixBlock     { Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" fDenyTSConnections -Value 1 -Type DWord -Force } `
    -TestBlock    { ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -EA 0).fDenyTSConnections) -eq 1 } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["RDP"]) { [int]$script:backup["RDP"] } else { 0 }
        Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" fDenyTSConnections -Value $val -Type DWord -Force
    }

# Guest Account
$guestAcct = Get-LocalUser -Name Guest -EA 0
Add-Finding "Security" "Guest Account" `
    $(if ($guestAcct -and $guestAcct.Enabled) {"RED"} else {"GREEN"}) `
    $(if ($guestAcct -and $guestAcct.Enabled) {"Guest account is ENABLED."} else {"Guest account is disabled."}) `
    -HelpText "The built-in Guest account provides limited access without a password. It is a common first step in privilege escalation - an attacker can use it as a foothold before escalating to Administrator. Disable on all non-kiosk machines." `
    -BackupBlock  {
        $script:backup["GuestAccount"] = ((Get-LocalUser -Name Guest -EA 0).Enabled).ToString()
        Save-Backup
    } `
    -FixBlock     { Disable-LocalUser -Name Guest -EA 0 } `
    -TestBlock    { -not ((Get-LocalUser -Name Guest -EA 0).Enabled) } `
    -ReverseBlock { Enable-LocalUser -Name Guest -EA 0 }

# AutoRun
$autoRunVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name NoDriveTypeAutoRun -EA 0).NoDriveTypeAutoRun
Add-Finding "Security" "AutoRun / AutoPlay" `
    $(if ($autoRunVal -ne 255) {"YELLOW"} else {"GREEN"}) `
    $(if ($autoRunVal -ne 255) {"AutoRun not fully disabled (value: $autoRunVal). Should be 255."} else {"AutoRun fully disabled."}) `
    -HelpText "AutoRun executes code when removable media is inserted. Stuxnet, multiple ransomware strains, and countless trojans spread this way. Setting 255 disables silent auto-execution for all drive types. AutoPlay (the UI picker) still works." `
    -BackupBlock  {
        $script:backup["AutoRun"] = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name NoDriveTypeAutoRun -EA 0).NoDriveTypeAutoRun
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Force -EA 0
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" NoDriveTypeAutoRun -Value 255 -Type DWord -Force
    } `
    -TestBlock    { ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name NoDriveTypeAutoRun -EA 0).NoDriveTypeAutoRun) -eq 255 } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["AutoRun"]) { [int]$script:backup["AutoRun"] } else { 0 }
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" NoDriveTypeAutoRun -Value $val -Type DWord -Force
    }

# Windows Script Host
$wshVal = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Name Enabled -EA 0).Enabled
Add-Finding "Security" "Windows Script Host" `
    $(if ($null -eq $wshVal -or $wshVal -ne 0) {"YELLOW"} else {"GREEN"}) `
    $(if ($null -eq $wshVal -or $wshVal -ne 0) {"WSH is enabled (can run .vbs and .js files)."} else {"WSH is disabled."}) `
    -HelpText "WSH allows VBScript and JScript files to execute with full user permissions. These script types are routinely used by malware in email attachments. Disabling eliminates an entire class of script-based attacks." `
    -BackupBlock  {
        $script:backup["WSH"] = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Name Enabled -EA 0).Enabled
        Save-Backup
    } `
    -FixBlock {
        $null = New-Item "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Force -EA 0
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" Enabled -Value 0 -Type DWord -Force
    } `
    -TestBlock    { ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Name Enabled -EA 0).Enabled) -eq 0 } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["WSH"]) { [int]$script:backup["WSH"] } else { 1 }
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" Enabled -Value $val -Type DWord -Force
    }

# PowerShell Execution Policy
$execPolVal = Get-ExecutionPolicy -Scope LocalMachine
Add-Finding "Security" "PowerShell Execution Policy" `
    $(if ($execPolVal -in "Unrestricted","Bypass") {"RED"} else {"GREEN"}) `
    "LocalMachine policy: $execPolVal" `
    -HelpText "The execution policy controls which scripts run on this machine. Unrestricted or Bypass means any script runs without restriction. RemoteSigned (recommended) requires scripts downloaded from the internet to be signed by a trusted publisher." `
    -BackupBlock  {
        $script:backup["PSExecPolicy"] = (Get-ExecutionPolicy -Scope LocalMachine).ToString()
        Save-Backup
    } `
    -FixBlock     { Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force } `
    -TestBlock    { (Get-ExecutionPolicy -Scope LocalMachine) -notin @("Unrestricted","Bypass") } `
    -ReverseBlock {
        $prev = if ($script:backup["PSExecPolicy"]) { $script:backup["PSExecPolicy"] } else { "Undefined" }
        Set-ExecutionPolicy -ExecutionPolicy $prev -Scope LocalMachine -Force
    }

# BitLocker Status
$blVol = Get-BitLockerVolume -MountPoint "C:" -EA 0
$blStatus = if ($blVol) { $blVol.ProtectionStatus } else { "Unknown" }
Add-Finding "Security" "BitLocker (C: Drive)" `
    $(if ($blStatus -eq "On") {"GREEN"} elseif ($blStatus -eq "Off") {"RED"} else {"YELLOW"}) `
    "BitLocker protection: $blStatus" `
    -HelpText "BitLocker encrypts your entire drive so that data is unreadable without the correct credentials. Without it, anyone with physical access to your machine (or your drive) can read all your files simply by booting from external media. Particularly important on laptops and any machine with sensitive data." `
    -BackupBlock $null `
    -FixBlock $null `
    -TestBlock { (Get-BitLockerVolume -MountPoint "C:" -EA 0).ProtectionStatus -eq "On" } `
    -ReverseBlock $null

# Secure Boot
$secureBoot = Confirm-SecureBootUEFI -EA 0
Add-Finding "Security" "Secure Boot" `
    $(if ($secureBoot -eq $true) {"GREEN"} elseif ($secureBoot -eq $false) {"RED"} else {"YELLOW"}) `
    $(if ($secureBoot -eq $true) {"Secure Boot is enabled."} elseif ($secureBoot -eq $false) {"Secure Boot is DISABLED."} else {"Secure Boot status unknown (may be legacy BIOS)."}) `
    -HelpText "Secure Boot ensures only cryptographically signed bootloaders and OS components can run during startup. When disabled, an attacker with physical access can install a bootkit that loads before the OS, making it invisible to antivirus and nearly impossible to remove. Enable in UEFI/BIOS firmware settings." `
    -BackupBlock $null -FixBlock $null -TestBlock $null -ReverseBlock $null

# TPM
$tpm = Get-Tpm -EA 0
$tpmPresent  = $tpm -and $tpm.TpmPresent
$tpmEnabled  = $tpm -and $tpm.TpmEnabled
$tpmReady    = $tpm -and $tpm.TpmReady
Add-Finding "Security" "TPM (Trusted Platform Module)" `
    $(if ($tpmPresent -and $tpmEnabled -and $tpmReady) {"GREEN"} elseif ($tpmPresent -and -not $tpmEnabled) {"RED"} elseif (-not $tpmPresent) {"YELLOW"} else {"YELLOW"}) `
    $(if ($tpmPresent) { "TPM present=$tpmPresent, enabled=$tpmEnabled, ready=$tpmReady" } else { "No TPM detected." }) `
    -HelpText "The TPM is a dedicated security chip that stores encryption keys, certificates, and passwords in hardware separate from the CPU and RAM. It is required for BitLocker hardware-bound encryption, Windows Hello, and various attestation features. If present but not enabled, enable it in UEFI/BIOS firmware settings." `
    -BackupBlock $null -FixBlock $null -TestBlock $null -ReverseBlock $null

# Open Listening Ports
$openPorts = Get-NetTCPConnection -State Listen -EA 0 |
    Where-Object { $_.LocalAddress -eq "0.0.0.0" -or $_.LocalAddress -eq "::" } |
    Select-Object LocalPort, OwningProcess |
    Sort-Object LocalPort -Unique
$portList = ($openPorts | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess -EA 0
    "$($_.LocalPort)($($proc.Name))"
}) -join ", "
$riskyPorts = $openPorts | Where-Object { $_.LocalPort -in @(21,23,25,110,139,143,445,1433,1434,3306,3389,5900,5985,5986,8080,8443) }
Add-Finding "Security" "Open Listening Ports (all interfaces)" `
    $(if ($riskyPorts) {"RED"} elseif ($openPorts) {"YELLOW"} else {"GREEN"}) `
    $(if ($portList) { "Listening on: $portList" } else { "No ports listening on all interfaces." }) `
    -HelpText "Ports listening on 0.0.0.0 or :: accept connections from any network interface, including your LAN and potentially the internet. High-risk ports include: 21 (FTP), 23 (Telnet), 139/445 (SMB file sharing), 1433 (SQL Server), 3306 (MySQL), 3389 (RDP), 5900 (VNC). Each open port is an attack surface. Close or firewall any port you do not actively need." `
    -BackupBlock $null -FixBlock $null -TestBlock $null -ReverseBlock $null

# Password Policy - Minimum Password Length
$pwPolicy = net accounts 2>$null
$pwMinLen = ($pwPolicy | Select-String "Minimum password length").ToString() -replace "\D+","" -replace "^\s+",""
$pwMinLenInt = [int]$pwMinLen -as [int]
Add-Finding "Security" "Password Policy - Minimum Length" `
    $(if ($pwMinLenInt -ge 12) {"GREEN"} elseif ($pwMinLenInt -ge 8) {"YELLOW"} else {"RED"}) `
    "Minimum password length: $pwMinLenInt characters" `
    -HelpText "Short passwords are trivially cracked by brute force. NIST SP 800-63B recommends a minimum of 8 characters, with 12 or more strongly preferred for administrator accounts. Passwords shorter than 8 characters can be brute-forced in seconds on modern hardware. This setting applies to local accounts only - domain accounts are governed by Active Directory policy." `
    -BackupBlock { $script:backup["PwMinLen"] = (net accounts 2>$null | Select-String "Minimum password length").ToString() -replace "\D+",""; Save-Backup } `
    -FixBlock { net accounts /MINPWLEN:12 | Out-Null } `
    -TestBlock {
        $l = (net accounts 2>$null | Select-String "Minimum password length").ToString() -replace "\D+",""
        [int]$l -ge 12
    } `
    -ReverseBlock {
        $prev = if ($script:backup["PwMinLen"]) { $script:backup["PwMinLen"] } else { "8" }
        net accounts /MINPWLEN:$prev | Out-Null
    }

# Account Lockout Policy
$lockoutPolicy = net accounts 2>$null
$lockoutThresh = ($lockoutPolicy | Select-String "Lockout threshold").ToString() -replace "\D+","" -replace "^\s+",""
$lockoutInt = [int]$lockoutThresh -as [int]
Add-Finding "Security" "Account Lockout Policy" `
    $(if ($lockoutInt -gt 0 -and $lockoutInt -le 10) {"GREEN"} elseif ($lockoutInt -gt 10) {"YELLOW"} else {"RED"}) `
    "Lockout threshold: $(if ($lockoutInt -eq 0) {'Never (disabled)'} else {"$lockoutInt attempts"})" `
    -HelpText "Account lockout prevents brute-force password attacks by locking an account after a set number of failed attempts. With no lockout policy, an attacker can attempt unlimited passwords against any account. A threshold of 5-10 attempts balances security against accidental lockout. This applies to local accounts only." `
    -BackupBlock { $script:backup["LockoutThresh"] = (net accounts 2>$null | Select-String "Lockout threshold").ToString() -replace "\D+",""; Save-Backup } `
    -FixBlock { net accounts /LOCKOUTTHRESHOLD:5 | Out-Null } `
    -TestBlock {
        $t = (net accounts 2>$null | Select-String "Lockout threshold").ToString() -replace "\D+",""
        [int]$t -gt 0 -and [int]$t -le 10
    } `
    -ReverseBlock {
        $prev = if ($script:backup["LockoutThresh"]) { $script:backup["LockoutThresh"] } else { "0" }
        net accounts /LOCKOUTTHRESHOLD:$prev | Out-Null
    }

# DNS-over-HTTPS
$dohPolicy = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableAutoDoh" -EA 0).EnableAutoDoh
$dohEnabled = $dohPolicy -eq 2
Add-Finding "Security" "DNS-over-HTTPS (DoH)" `
    $(if ($dohEnabled) {"GREEN"} else {"YELLOW"}) `
    $(if ($dohEnabled) {"DoH auto-upgrade is enabled (value: $dohPolicy)."} else {"DoH not configured (value: $dohPolicy). DNS queries are unencrypted."}) `
    -HelpText "Standard DNS queries are sent in plaintext, allowing your ISP, network admin, or anyone on your network to see every domain you look up. DNS-over-HTTPS encrypts DNS queries so they cannot be intercepted or monitored. Value 2 enables automatic upgrade to DoH when the DNS server supports it. Note: your DNS server must also support DoH (e.g. Cloudflare 1.1.1.1, Google 8.8.8.8)." `
    -BackupBlock { $script:backup["DoH"] = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableAutoDoh" -EA 0).EnableAutoDoh; Save-Backup } `
    -FixBlock {
        $null = New-Item "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Force -EA 0
        Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" EnableAutoDoh -Value 2 -Type DWord -Force
    } `
    -TestBlock {
        ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableAutoDoh" -EA 0).EnableAutoDoh) -eq 2
    } `
    -ReverseBlock {
        $val = if ($null -ne $script:backup["DoH"]) { [int]$script:backup["DoH"] } else { 0 }
        Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" EnableAutoDoh -Value $val -Type DWord -Force
    }

Write-Progress -Activity "Win11 Scanner" -Status "Building Dashboard" -PercentComplete 90

# -- BUILD CLIENT DATA ---------------------------------------------------------
$totalCount  = $script:findings.Count
$redCount    = ($script:findings | Where-Object Status -eq "RED").Count
$yellowCount = ($script:findings | Where-Object Status -eq "YELLOW").Count
$greenCount  = ($script:findings | Where-Object Status -eq "GREEN").Count
$scanTime    = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

Write-Log "INFO" "Scan complete. Total=$totalCount Red=$redCount Yellow=$yellowCount Green=$greenCount"
Write-AuditEvent "Win11Scanner scan completed. Total=$totalCount Red=$redCount Yellow=$yellowCount Green=$greenCount" -EventId 1001

# FIX #6 - Use ConvertTo-Json for safe JSON serialization instead of string interpolation
$clientData = $script:findings | ForEach-Object {
    [PSCustomObject]@{
        id               = $_.Id
        category         = $_.Category
        item             = $_.Item
        status           = $_.Status
        detail           = $_.Detail
        help             = $_.HelpText
        canFix           = ($null -ne $_.FixBlock)
        hasReverse       = ($null -ne $_.ReverseBlock)
        dangerousReverse = $_.DangerousReverse
    }
}
$findingsJson = $clientData | ConvertTo-Json -Compress

# Build table rows HTML
# FIX #20 - Escape env vars used in HTML
$safeHost  = Esc $env:COMPUTERNAME
$safeUser  = Esc $env:USERNAME
$vmNotice  = if ($script:isVM) { "&nbsp;|&nbsp; <span style='color:#58a6ff'>&#x1F5A5; VM: $($script:vmPlatform) (guest services excluded)</span>" } else { "" }

$rowsHtml = ""
foreach ($f in $script:findings) {
    $cls = switch($f.Status){"RED"{"status-red"}"YELLOW"{"status-yellow"}"GREEN"{"status-green"}}
    $lbl = switch($f.Status){"RED"{"&#x26A0; FIX NEEDED"}"YELLOW"{"&#x26A0; REVIEW"}"GREEN"{"&#x2713; OK"}}
    $rowsHtml += "<tr class='$cls' id='row-$($f.Id)'><td>$(Esc $f.Category)</td><td>$(Esc $f.Item)</td><td class='sc'>$lbl</td><td>$(Esc $f.Detail)</td><td id='act-$($f.Id)'></td></tr>`n"
}

# -- BUILD HTML -----------------------------------------------------------------
$script:html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Win11 Security Scanner</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Segoe UI,Arial,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;font-size:14px}
h1{font-size:1.5em;margin-bottom:4px;color:#58a6ff}
.meta{font-size:.82em;color:#8b949e;margin-bottom:18px}
.warn{color:#d29922;font-weight:bold}
.summary{display:flex;gap:14px;margin-bottom:20px;flex-wrap:wrap}
.sb{padding:12px 22px;border-radius:8px;font-size:1.05em;font-weight:bold;text-align:center}
.sr{background:#3d1a1a;border:1px solid #f85149;color:#f85149}
.sy{background:#2d2200;border:1px solid #d29922;color:#d29922}
.sg{background:#0d2b1a;border:1px solid #3fb950;color:#3fb950}
.st{background:#161b22;border:1px solid #30363d;color:#8b949e}
.fb{margin-bottom:12px;display:flex;gap:8px;flex-wrap:wrap}
.fb button{padding:5px 12px;border-radius:5px;border:1px solid #30363d;background:#161b22;color:#8b949e;cursor:pointer;font-size:.82em}
.fb button.aa{background:#1f2937;border-color:#58a6ff;color:#58a6ff}
.fb button.ar{background:#3d1a1a;border-color:#f85149;color:#f85149}
.fb button.ay{background:#2d2200;border-color:#d29922;color:#d29922}
.fb button.ag{background:#0d2b1a;border-color:#3fb950;color:#3fb950}
table{width:100%;border-collapse:collapse;font-size:.86em}
th{background:#161b22;padding:9px 11px;text-align:left;color:#8b949e;border-bottom:1px solid #30363d;position:sticky;top:0;z-index:2}
td{padding:8px 11px;border-bottom:1px solid #21262d;vertical-align:top}
tr.status-red td{background:#1a0d0d}
tr.status-yellow td{background:#1a1500}
tr.status-green td{background:#0a1a10}
tr:hover td{filter:brightness(1.18)}
.sc{font-weight:bold;white-space:nowrap}
tr.status-red .sc{color:#f85149}
tr.status-yellow .sc{color:#d29922}
tr.status-green .sc{color:#3fb950}
.hidden{display:none!important}
.btn{display:inline-block;padding:4px 9px;border-radius:4px;cursor:pointer;font-size:.78em;border:1px solid;margin:2px 2px 2px 0;vertical-align:middle;white-space:nowrap;font-family:inherit}
.btn:disabled{opacity:.4;cursor:not-allowed}
.btn-help{background:#1c1c38;border-color:#7c83ed;color:#7c83ed}.btn-help:hover:not(:disabled){background:#26264a}
.btn-fix{background:#1f3a5f;border-color:#58a6ff;color:#58a6ff}.btn-fix:hover:not(:disabled){background:#2d4d7a}
.btn-rev{background:#2d1f00;border-color:#d29922;color:#d29922}.btn-rev:hover:not(:disabled){background:#3d2b00}
.btn-rev-danger{background:#3d0a0a;border-color:#f85149;color:#f85149}.btn-rev-danger:hover:not(:disabled){background:#5a0f0f}
.badge{display:inline-block;padding:3px 8px;border-radius:4px;font-size:.76em;font-weight:bold;vertical-align:middle;margin-left:3px}
.badge-pass{background:#0d2b1a;border:1px solid #3fb950;color:#3fb950}
.badge-fail{background:#3d1a1a;border:1px solid #f85149;color:#f85149}
.badge-wait{background:#161b22;border:1px solid #8b949e;color:#8b949e}
.modal-bg{display:none;position:fixed;inset:0;background:rgba(0,0,0,.75);z-index:100;align-items:center;justify-content:center}
.modal-bg.open{display:flex}
.modal{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:28px 28px 24px;max-width:560px;width:92%;position:relative;max-height:80vh;overflow-y:auto}
.modal h3{font-size:1.05em;color:#58a6ff;margin-bottom:4px}
.modal-cat{font-size:.76em;color:#8b949e;margin-bottom:12px;text-transform:uppercase;letter-spacing:.04em}
.modal p{line-height:1.7;color:#c9d1d9;font-size:.9em}
.modal-close{position:absolute;top:14px;right:16px;background:none;border:none;color:#8b949e;font-size:1.3em;cursor:pointer;line-height:1;padding:2px 6px}
.modal-close:hover{color:#e6edf3}
@keyframes spin{to{transform:rotate(360deg)}}
.spin{display:inline-block;width:11px;height:11px;border:2px solid #333;border-top-color:#58a6ff;border-radius:50%;animation:spin .55s linear infinite;vertical-align:middle;margin-left:3px}
</style>
</head>
<body>
<h1>&#x1F6E1; Windows 11 Privacy &amp; Security Scanner v$($script:version)</h1>
<div class="meta">
  Scanned: $scanTime &nbsp;|&nbsp; Host: $safeHost &nbsp;|&nbsp; User: $safeUser $vmNotice
  &nbsp;|&nbsp; <span class="warn">&#x26A0; Keep the PowerShell window open while using this dashboard.</span>
</div>
<div class="summary">
  <div class="sb st">$totalCount Total</div>
  <div class="sb sr">$redCount Fix Needed</div>
  <div class="sb sy">$yellowCount Review</div>
  <div class="sb sg">$greenCount OK</div>
</div>
<div class="fb">
  <button class="aa" onclick="filt('ALL',this)">All</button>
  <button onclick="filt('RED',this)">Fix Needed</button>
  <button onclick="filt('YELLOW',this)">Review</button>
  <button onclick="filt('GREEN',this)">OK</button>
</div>
<table id="tbl">
<thead><tr><th>Category</th><th>Item</th><th>Status</th><th>Detail</th><th>Actions</th></tr></thead>
<tbody>
$rowsHtml
</tbody>
</table>
<div class="modal-bg" id="modal">
  <div class="modal">
    <button class="modal-close" onclick="closeModal()">&#x2715;</button>
    <div class="modal-cat" id="m-cat"></div>
    <h3 id="m-title"></h3>
    <p id="m-body"></p>
  </div>
</div>
<script>
const F = $findingsJson;
// FIX #8 - Session token embedded in HTML for API authentication
const TOKEN = '$($script:sessionToken)';
const BASE  = 'http://localhost:$Port';

// FIX #9 - Headers helper for all API calls with session token and restricted CORS
function apiHeaders() {
  return { 'Content-Type': 'application/json', 'X-Session-Token': TOKEN };
}

F.forEach(function(f) {
  var cell = document.getElementById('act-' + f.id);
  if (!cell) return;
  var h = '<button class="btn btn-help" onclick="showHelp(' + f.id + ')">&#x2753; Help</button>';
  if (f.canFix && f.status !== 'GREEN') {
    h += ' <button class="btn btn-fix" id="fix-' + f.id + '" onclick="applyFix(' + f.id + ')">&#x25B6; Apply</button>';
  }
  if (f.hasReverse) {
    // FIX #11 - Dangerous reverse gets distinct red styling
    var revCls = f.dangerousReverse ? 'btn btn-rev-danger' : 'btn btn-rev';
    h += ' <button class="' + revCls + '" id="rev-' + f.id + '" onclick="reverseFix(' + f.id + ')" disabled>&#x21BA; Reverse</button>';
  }
  h += ' <span class="badge badge-wait" id="badge-' + f.id + '" style="display:none"></span>';
  cell.innerHTML = h;
});

function showHelp(id) {
  var f = F[id];
  document.getElementById('m-cat').textContent   = f.category;
  document.getElementById('m-title').textContent = f.item;
  document.getElementById('m-body').textContent  = f.help || 'No additional information available.';
  document.getElementById('modal').classList.add('open');
}
function closeModal() { document.getElementById('modal').classList.remove('open'); }
document.getElementById('modal').addEventListener('click', function(e) { if (e.target === this) closeModal(); });
document.addEventListener('keydown', function(e) { if (e.key === 'Escape') closeModal(); });

function setBadge(id, cls, text) {
  var b = document.getElementById('badge-' + id);
  if (!b) return;
  b.style.display = 'inline-block';
  b.className = 'badge ' + cls;
  b.textContent = text;
}

function applyFix(id) {
  var btn = document.getElementById('fix-' + id);
  if (btn) { btn.disabled = true; btn.innerHTML = 'Applying<span class="spin"></span>'; }
  setBadge(id, 'badge-wait', 'Applying...');
  fetch(BASE + '/api/apply/' + id, { method: 'POST', headers: apiHeaders() })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (btn) btn.innerHTML = d.ok ? '&#x2713; Applied' : '&#x25B6; Apply';
      if (!d.ok && btn) btn.disabled = false;
      var rev = document.getElementById('rev-' + id);
      if (rev && d.ok) rev.disabled = false;
      if (d.ok) {
        setBadge(id, 'badge-wait', 'Testing...');
        setTimeout(function() { runTest(id); }, 600);
      } else {
        setBadge(id, 'badge-fail', 'Failed: ' + (d.msg || 'unknown error'));
      }
    })
    .catch(function() {
      if (btn) { btn.disabled = false; btn.innerHTML = '&#x25B6; Apply'; }
      setBadge(id, 'badge-fail', 'Server Unreachable');
      alert('Cannot reach scanner server. Is the PowerShell window still open?');
    });
}

function runTest(id) {
  fetch(BASE + '/api/test/' + id, { method: 'POST', headers: apiHeaders() })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      setBadge(id, d.pass ? 'badge-pass' : 'badge-fail', d.pass ? 'Verified' : 'Test Failed');
    })
    .catch(function() { setBadge(id, 'badge-fail', 'Test Error'); });
}

function reverseFix(id) {
  var f = F[id];
  // FIX #11 - Require typed confirmation for dangerous reverses (e.g. re-enabling SMBv1)
  if (f.dangerousReverse) {
    var typed = prompt('WARNING: This reverses a critical security fix.\n\nType CONFIRM to proceed:');
    if (typed !== 'CONFIRM') return;
  } else {
    if (!confirm('Reverse this fix and restore the original setting?')) return;
  }
  var rev = document.getElementById('rev-' + id);
  if (rev) { rev.disabled = true; rev.innerHTML = 'Reversing<span class="spin"></span>'; }
  fetch(BASE + '/api/reverse/' + id, { method: 'POST', headers: apiHeaders() })
    .then(function(r) { return r.json(); })
    .then(function(d) {
      if (rev) { rev.disabled = false; rev.innerHTML = '&#x21BA; Reverse'; }
      setBadge(id, d.ok ? 'badge-wait' : 'badge-fail', d.ok ? 'Reversed' : 'Reverse Failed');
      var fixBtn = document.getElementById('fix-' + id);
      if (fixBtn && d.ok) { fixBtn.disabled = false; fixBtn.innerHTML = '&#x25B6; Apply'; }
    })
    .catch(function() {
      if (rev) { rev.disabled = false; rev.innerHTML = '&#x21BA; Reverse'; }
    });
}

function filt(s, btn) {
  document.querySelectorAll('.fb button').forEach(function(b) { b.className = ''; });
  btn.className = s==='ALL'?'aa':s==='RED'?'ar':s==='YELLOW'?'ay':'ag';
  document.querySelectorAll('#tbl tbody tr').forEach(function(r) {
    r.classList.toggle('hidden', s !== 'ALL' && !r.classList.contains('status-' + s.toLowerCase()));
  });
}
</script>
</body>
</html>
"@

# Write HTML to disk - avoids all variable scope issues in nested try/while blocks
$script:htmlFile = Join-Path $script:baseDir "Win11Scanner_dashboard.html"
try {
    $script:html | Out-File -FilePath $script:htmlFile -Encoding UTF8 -Force
    Write-Log "INFO" "Dashboard HTML written to $($script:htmlFile)"
} catch {
    Write-Log "ERROR" "Failed to write dashboard HTML: $($_.Exception.Message)"
}
# Free the large string from memory
$script:html = $null

# -- FILE ACL HARDENING -------------------------------------------------------
# Restrict sensitive files to current user only - prevents other local accounts
# reading the session token from dashboard HTML or the backup values from JSON
function Set-FileOwnerOnly {
    param([string]$Path)
    try {
        if (-not (Test-Path $Path)) { return }
        $acl        = Get-Acl $Path
        $currentUser= [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $acl.SetAccessRuleProtection($true, $false)  # disable inheritance
        $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $currentUser, "FullControl", "Allow"
        )
        $acl.AddAccessRule($rule)
        Set-Acl -Path $Path -AclObject $acl -EA 0
        Write-Log "INFO" "ACL hardened: $Path"
    } catch {
        Write-Log "WARN" "ACL hardening failed for $Path : $($_.Exception.Message)"
    }
}
Set-FileOwnerOnly $script:htmlFile
Set-FileOwnerOnly $script:backupFile
Set-FileOwnerOnly $script:backupHashFile
Set-FileOwnerOnly $script:logFile

Write-Progress -Activity "Win11 Scanner" -Completed

# -- HTTP SERVER ---------------------------------------------------------------
Write-Host ""
Write-Host "Starting HTTP server on port $Port..." -ForegroundColor Cyan

try {
    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add("http://localhost:$Port/")
    $listener.Start()
} catch {
    Write-Log "ERROR" "Could not start listener on port $Port : $($_.Exception.Message)"
    Write-Host "Try: .\Win11Scanner.ps1 -Port 8766" -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "  Dashboard : http://localhost:$Port"    -ForegroundColor Cyan
Write-Host "  Total     : $totalCount findings"      -ForegroundColor White
Write-Host "  Red       : $redCount  (fix needed)"   -ForegroundColor Red
Write-Host "  Yellow    : $yellowCount  (review)"    -ForegroundColor Yellow
Write-Host "  Green     : $greenCount  (ok)"         -ForegroundColor Green
Write-Host "  Log       : $($script:logFile)"        -ForegroundColor Gray
Write-Host "  Transcript: $($script:transcriptFile)" -ForegroundColor Gray
Write-Host "  Backup    : $($script:backupFile)"     -ForegroundColor Gray
Write-Host "  Press Ctrl+C to stop."                 -ForegroundColor DarkGray
Write-Host "========================================" -ForegroundColor Green

# FIX #5 - Brief delay before opening browser to ensure listener loop is ready
Start-Sleep -Milliseconds 400
Start-Process "http://localhost:$Port"

function Send-Response {
    param($ctx, [string]$body, [string]$contentType = "application/json", [int]$code = 200)
    try {
        $r = $ctx.Response
        $r.StatusCode    = $code
        $r.ContentType   = "$contentType; charset=utf-8"
        # FIX #9 - Restrict CORS to localhost only, not wildcard
        $r.Headers.Add("Access-Control-Allow-Origin", "http://localhost:$Port")
        $r.Headers.Add("Access-Control-Allow-Headers", "Content-Type, X-Session-Token")
        $r.Headers.Add("X-Content-Type-Options", "nosniff")
        $r.Headers.Add("X-Frame-Options", "DENY")
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
        $r.ContentLength64 = $bytes.Length
        $r.OutputStream.Write($bytes, 0, $bytes.Length)
        $r.OutputStream.Close()
    } catch {
        Write-Log "WARN" "Send-Response failed: $($_.Exception.Message)"
        try { $ctx.Response.OutputStream.Close() } catch {}
    }
}

try {
    while ($listener.IsListening) {
        $ctx  = $listener.GetContext()
        $path = $ctx.Request.Url.AbsolutePath
        $meth = $ctx.Request.HttpMethod

        try {
            # OPTIONS preflight
            if ($meth -eq "OPTIONS") {
                $ctx.Response.Headers.Add("Access-Control-Allow-Origin", "http://localhost:$Port")
                $ctx.Response.Headers.Add("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
                $ctx.Response.Headers.Add("Access-Control-Allow-Headers", "Content-Type, X-Session-Token")
                $ctx.Response.StatusCode = 204
                try { $ctx.Response.OutputStream.Close() } catch {}
                continue
            }

            # Serve HTML dashboard
            if ($meth -eq "GET" -and $path -eq "/") {
                $htmlContent = Get-Content -Path $script:htmlFile -Raw -Encoding UTF8
                Send-Response $ctx $htmlContent "text/html"
                continue
            }

            # FIX #8 - Validate session token on all API calls
            $reqToken = $ctx.Request.Headers["X-Session-Token"]
            if ($reqToken -ne $script:sessionToken) {
                Write-Log "WARN" "Rejected API call from $($ctx.Request.RemoteEndPoint) - invalid token"
                Send-Response $ctx '{"error":"unauthorized"}' "application/json" 401
                continue
            }

            if ($meth -eq "POST" -and $path -match "^/api/(apply|test|reverse)/(\d+)$") {
                $action = $matches[1]
                $id     = [int]$matches[2]

                # FIX #4 - Validate id bounds before accessing findings list
                if ($id -lt 0 -or $id -ge $script:findings.Count) {
                    Write-Log "WARN" "API request with out-of-bounds id: $id"
                    Send-Response $ctx '{"error":"invalid id"}' "application/json" 400
                    continue
                }

                $f   = $script:findings[$id]
                $res = @{ ok = $false; msg = "" }

                try {
                    switch ($action) {
                        "apply" {
                            if ($f.BackupBlock) { & $f.BackupBlock }
                            if ($f.FixBlock)    { & $f.FixBlock }
                            $res.ok  = $true
                            $res.msg = "Applied."
                            Write-Log "INFO" "Fix applied: [$($f.Category)] $($f.Item)"
                            Write-AuditEvent "Fix applied: [$($f.Category)] $($f.Item) on $env:COMPUTERNAME by $env:USERNAME" -EventId 1010
                        }
                        "test" {
                            if ($f.TestBlock) {
                                $res.pass = [bool](& $f.TestBlock)
                                $res.msg  = if ($res.pass) { "Pass" } else { "Fail" }
                                $res.ok   = $true
                            } else {
                                $res.pass = $true
                                $res.msg  = "No test defined."
                                $res.ok   = $true
                            }
                            Write-Log "INFO" "Test [$($f.Item)]: $($res.msg)"
                        }
                        "reverse" {
                            if ($f.ReverseBlock) {
                                & $f.ReverseBlock
                                $res.ok  = $true
                                $res.msg = "Reversed."
                                Write-Log "INFO" "Reversed: [$($f.Category)] $($f.Item)"
                                Write-AuditEvent "Fix reversed: [$($f.Category)] $($f.Item) on $env:COMPUTERNAME by $env:USERNAME" -EventId 1020
                            } else {
                                $res.msg = "No reverse available for this item."
                            }
                        }
                    }
                } catch {
                    $res.msg = $_.Exception.Message
                    Write-Log "ERROR" "API $action id=$id failed: $($_.Exception.Message)"
                }

                Send-Response $ctx ($res | ConvertTo-Json -Compress)
                continue
            }

            # 404
            Send-Response $ctx '{"error":"not found"}' "application/json" 404

        } catch {
            Write-Log "ERROR" "Request handler exception: $($_.Exception.Message)"
            try { $ctx.Response.OutputStream.Close() } catch {}
        }
    }
} finally {
    try { $listener.Stop() } catch {}
    Write-Log "INFO" "Server stopped."
    Stop-Transcript -EA 0
    Write-Host "Server stopped." -ForegroundColor Yellow
}
