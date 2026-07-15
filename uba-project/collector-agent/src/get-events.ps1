# get-events.ps1
# Collects real Windows Event Log entries since a specific datetime.
# Must be run as Administrator.

param(
    [int]$MinutesBack    = 2,
    [string]$SinceDateTime = ""
)

# Determine start time
if ($SinceDateTime -ne "") {
    try {
        $StartTime = [datetime]::Parse($SinceDateTime).ToLocalTime()
    } catch {
        $StartTime = (Get-Date).AddMinutes(-$MinutesBack)
    }
} else {
    $StartTime = (Get-Date).AddMinutes(-$MinutesBack)
}

$HostName = $env:COMPUTERNAME
$results  = @()

# ================================================================
# ENSURE AUDIT POLICIES ARE ENABLED ON EVERY RUN
# ================================================================
try {
    auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:"File System" /success:enable | Out-Null
    wevtutil sl "Microsoft-Windows-DriverFrameworks-UserMode/Operational" /e:true 2>$null
} catch { }

# ================================================================
# BITWISE FILE ACTION DECODER (Task 3 fix)
# Windows sends combined masks like 0x12019f, not simple 0x1 or 0x2
# ================================================================
function Get-FileActions($accessMaskHex) {
    if ([string]::IsNullOrWhiteSpace($accessMaskHex)) { return @("access") }
    $mask = 0
    try { $mask = [Convert]::ToInt64($accessMaskHex, 16) } catch { return @("access") }
    $actions = @()
    if ($mask -band 0x10000) { $actions += "delete" }
    if ($mask -band 0x2)     { $actions += "write"  }
    if ($mask -band 0x100)   { $actions += "write"  }
    if ($mask -band 0x10)    { $actions += "write"  }
    if ($mask -band 0x4)     { $actions += "append" }
    if ($mask -band 0x1)     { $actions += "read"   }
    if ($mask -band 0x80)    { $actions += "read"   }
    if ($mask -band 0x8)     { $actions += "read"   }
    $actions = $actions | Select-Object -Unique
    if ($actions.Count -eq 0) { return @("access") }
    return $actions
}

# ================================================================
# 1. LOGIN EVENTS
# 4624=Logon 4625=FailedLogon 4634=Logoff 4647=Logoff
# 4800=Locked 4801=Unlocked
# ================================================================
try {
    $logonEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = @(4624, 4625, 4634, 4647, 4800, 4801)
        StartTime = $StartTime
    } -ErrorAction SilentlyContinue

    foreach ($evt in $logonEvents) {
        $xml        = [xml]$evt.ToXml()
        $data       = $xml.Event.EventData.Data
        $targetUser = ($data | Where-Object { $_.Name -eq "TargetUserName" })."#text"
        $ipAddress  = ($data | Where-Object { $_.Name -eq "IpAddress"      })."#text"
        $logonType  = ($data | Where-Object { $_.Name -eq "LogonType"      })."#text"

        if ([string]::IsNullOrWhiteSpace($targetUser)) { continue }
        if ($targetUser -match "^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-|UMFD-|ANONYMOUS)") { continue }
        if ($targetUser -match "\`$$") { continue }

        $logonTypeLabel = switch ($logonType) {
            "2"  { "Interactive" }
            "3"  { "Network" }
            "7"  { "Unlock" }
            "10" { "RemoteInteractive" }
            "11" { "CachedInteractive" }
            default { if ($logonType) { "Type-$logonType" } else { "Interactive" } }
        }

        $action = switch ($evt.Id) {
            4800 { "Locked" }
            4801 { "Unlocked" }
            4634 { "Logoff" }
            4647 { "Logoff" }
            4625 { "FailedLogon" }
            default { "Logon" }
        }

        $results += [PSCustomObject]@{
            eventType       = "login"
            userId          = $targetUser
            sourceHost      = $HostName
            sourceCollector = "windows-event-log-collector"
            eventTimestamp  = $evt.TimeCreated.ToUniversalTime().ToString("o")
            rawEventId      = "login_$($evt.RecordId)"
            details         = @{
                logonType = $logonTypeLabel
                success   = ($evt.Id -eq 4624 -or $evt.Id -eq 4801)
                action    = $action
                ipAddress = if ($ipAddress -and $ipAddress -ne "-") { $ipAddress } else { "local" }
            }
        }
    }
} catch {
    [Console]::Error.WriteLine("[login] Error: $_")
}

# ================================================================
# 2. FILE ACCESS EVENTS — with bitwise action decoding
# ================================================================
try {
    $fileEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        Id        = @(4663, 4656)
        StartTime = $StartTime
    } -ErrorAction SilentlyContinue

    # Collect all file events first
    $fileRows = @()
    foreach ($evt in $fileEvents) {
        $xml         = [xml]$evt.ToXml()
        $data        = $xml.Event.EventData.Data
        $subjectUser = ($data | Where-Object { $_.Name -eq "SubjectUserName" })."#text"
        $objectName  = ($data | Where-Object { $_.Name -eq "ObjectName"      })."#text"
        $accessMask  = ($data | Where-Object { $_.Name -eq "AccessMask"      })."#text"
        $objectType  = ($data | Where-Object { $_.Name -eq "ObjectType"      })."#text"

        if ([string]::IsNullOrWhiteSpace($subjectUser)) { continue }
        if ($subjectUser -match "\`$$") { continue }
        if ([string]::IsNullOrWhiteSpace($objectName))  { continue }
        if ($objectType -and $objectType -ne "File")    { continue }

        # Skip Windows system paths — pure noise
        $skipPaths = @(
            "\Windows\", "\ProgramData\Microsoft\",
            "\AppData\Local\Temp\", "\AppData\Local\Microsoft\",
            "\Program Files\", "\Program Files (x86)\"
        )
        $isSystem = $false
        foreach ($skip in $skipPaths) {
            if ($objectName -like "*$skip*") { $isSystem = $true; break }
        }
        if ($isSystem) { continue }

        # Use bitwise decoder — this is the Task 3 fix
        $actions = Get-FileActions $accessMask
        $action  = $actions -join "+"

        $fileRows += [PSCustomObject]@{
            eventTimestamp = $evt.TimeCreated.ToUniversalTime().ToString("o")
            rawEventId     = "file_$($evt.RecordId)"
            subjectUser    = $subjectUser
            objectName     = $objectName
            action         = $action
        }
    }

    # Collapse repeated accesses to same file+user into one row per cycle
    $fileGroups = $fileRows | Group-Object { "$($_.subjectUser)|$($_.objectName)" }
    foreach ($g in $fileGroups) {
        $first      = $g.Group[0]
        $allActions = ($g.Group | ForEach-Object { $_.action }) -join "+" -split "\+" |
                      Select-Object -Unique
        $collapsed  = $allActions -join "+"

        $results += [PSCustomObject]@{
            eventType       = "file_access"
            userId          = $first.subjectUser
            sourceHost      = $HostName
            sourceCollector = "windows-event-log-collector"
            eventTimestamp  = $first.eventTimestamp
            rawEventId      = $first.rawEventId
            details         = @{
                filePath = $first.objectName
                action   = $collapsed
            }
        }
    }
} catch {
    [Console]::Error.WriteLine("[file] Error: $_")
}

# ================================================================
# ================================================================
# 3. USB EVENTS
# Event IDs confirmed on this machine:
#   2004 = device enumeration started (connected)
#   2006 = device enumeration ended (connected/ready)
#   2003 = device start (older Windows versions)
#   2100 = device disconnected
# Device info is in UserData/InstanceId NOT EventData
# ================================================================
try {
    $usbEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
        Id        = @(2003, 2004, 2006, 2100, 2101)
        StartTime = $StartTime
    } -ErrorAction SilentlyContinue

    $seenUsbRecords = @{}

    foreach ($evt in $usbEvents) {
        $xml = [xml]$evt.ToXml()

        # Device info is in UserData on this machine
        $instanceId = $null
        try {
            $instanceId = $xml.Event.UserData.ChildNodes[0].InstanceId
        } catch { }

        # Fallback to EventData
        if ([string]::IsNullOrWhiteSpace($instanceId)) {
            try {
                $data = $xml.Event.EventData.Data
                $instanceId = if ($data -is [array]) { $data[0]."#text" } else { $data."#text" }
            } catch { }
        }

        if ([string]::IsNullOrWhiteSpace($instanceId)) { continue }
        # Use simple string contains — avoids regex errors from backslashes in InstanceId
        $idUpper = $instanceId.ToUpper()
        $isUsbDevice = ($idUpper.Contains("USB") -or $idUpper.Contains("USBSTOR") -or
                        $idUpper.Contains("WPD") -or $idUpper.Contains("SANDISK") -or
                        $idUpper.Contains("CRUZER") -or $idUpper.Contains("DISK"))
        if (-not $isUsbDevice) { continue }

        $action = switch ($evt.Id) {
            2004 { "connected" }
            2006 { "connected" }
            2003 { "connected" }
            2100 { "disconnected" }
            2101 { "disconnected" }
            default { "connected" }
        }

        # Extract friendly name from InstanceId
        # Extract device name using string split - no regex to avoid backslash errors
        $deviceName = $instanceId
        try {
            $parts = $instanceId -split "&"
            $venPart  = $parts | Where-Object { $_.StartsWith("VEN_") }
            $prodPart = $parts | Where-Object { $_.StartsWith("PROD_") }
            if ($venPart -and $prodPart) {
                $vendor  = $venPart.Substring(4)  -replace "_", " "
                $product = $prodPart.Substring(5) -replace "_", " "
                $deviceName = "$vendor $product".Trim()
            } elseif ($prodPart) {
                $deviceName = $prodPart.Substring(5) -replace "_", " "
            }
        } catch {
            $deviceName = "USB Device"
        }

        # One log entry per unique RecordId
        $key = "$($evt.RecordId)"
        if ($seenUsbRecords.ContainsKey($key)) { continue }
        $seenUsbRecords[$key] = $true

        $results += [PSCustomObject]@{
            eventType       = "usb"
            userId          = $env:USERNAME
            sourceHost      = $HostName
            sourceCollector = "windows-event-log-collector"
            eventTimestamp  = $evt.TimeCreated.ToUniversalTime().ToString("o")
            rawEventId      = "usb_$($evt.RecordId)"
            details         = @{
                deviceId   = ($instanceId -replace "\", "_" -replace "#", "_")
                deviceName = $deviceName
                action     = $action
                vendorId   = ""
            }
        }
    }
} catch {
    [Console]::Error.WriteLine("[usb] Error: $_")
}

# 4. NETWORK — UNUSUAL PORTS ONLY (not 80/443/standard traffic)
# ================================================================
try {
    $standardPorts = @(80, 443, 53, 22, 25, 3306, 5432, 8080, 8443,
                       27017, 6379, 4000, 4001, 4002, 5001, 5173, 3000)

    $tcpConns   = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
    $processMap = @{}
    try { Get-Process | ForEach-Object { $processMap[$_.Id] = $_.ProcessName } } catch { }

    $seenEndpoints = @{}
    foreach ($conn in $tcpConns) {
        $remoteAddr = $conn.RemoteAddress
        $remotePort = $conn.RemotePort

        if ($remoteAddr -eq "127.0.0.1" -or $remoteAddr -eq "::1" -or
            $remoteAddr -eq "0.0.0.0"   -or $remoteAddr -match "^0\.") { continue }
        # Skip local LAN addresses (192.168.x.x / 10.x.x.x) — too noisy for threat detection
        if ($remoteAddr -match "^192\.168\." -or $remoteAddr -match "^10\.") { continue }
        if ($remotePort -in $standardPorts) { continue }

        $key = "$remoteAddr`:$remotePort"
        if ($seenEndpoints.ContainsKey($key)) { continue }
        $seenEndpoints[$key] = $true

        $processName = "unknown"
        if ($conn.OwningProcess -and $processMap.ContainsKey([int]$conn.OwningProcess)) {
            $processName = $processMap[[int]$conn.OwningProcess]
        }

        $results += [PSCustomObject]@{
            eventType       = "network"
            userId          = $env:USERNAME
            sourceHost      = $HostName
            sourceCollector = "windows-event-log-collector"
            eventTimestamp  = (Get-Date).ToUniversalTime().ToString("o")
            rawEventId      = "net_$($conn.LocalPort)_$remotePort`_$(Get-Date -Format 'HHmmss')"
            details         = @{
                destination      = $key
                protocol         = "TCP"
                bytesTransferred = 0
                processName      = $processName
                remotePort       = $remotePort
                isUnusualPort    = $true
            }
        }
    }
} catch {
    [Console]::Error.WriteLine("[network] Error: $_")
}

# ================================================================
# OUTPUT — stdout must contain ONLY valid JSON
# -AsArray not available on PowerShell < 6, handle manually
# ================================================================
if ($results.Count -eq 0) {
    Write-Output "[]"
} elseif ($results.Count -eq 1) {
    $json = $results[0] | ConvertTo-Json -Depth 5
    Write-Output "[$json]"
} else {
    $results | ConvertTo-Json -Depth 5
}
