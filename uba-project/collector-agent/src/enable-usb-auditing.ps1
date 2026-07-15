# enable-usb-auditing.ps1
# Run ONCE in Admin PowerShell to enable USB event logging.

Write-Host "Enabling USB event logging..." -ForegroundColor Cyan

try {
    wevtutil sl "Microsoft-Windows-DriverFrameworks-UserMode/Operational" /e:true
    Write-Host "OK: USB operational log enabled" -ForegroundColor Green
} catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
}

# Verify
try {
    $logInfo = wevtutil gl "Microsoft-Windows-DriverFrameworks-UserMode/Operational"
    $enabled = $logInfo | Select-String "enabled"
    Write-Host "Verification: $enabled" -ForegroundColor Green
} catch {
    Write-Host "Could not verify" -ForegroundColor Yellow
}

# Check existing events
Write-Host ""
Write-Host "Checking for existing USB events..." -ForegroundColor Cyan
try {
    $events = Get-WinEvent -LogName "Microsoft-Windows-DriverFrameworks-UserMode/Operational" -MaxEvents 5 -ErrorAction SilentlyContinue
    if ($events -and $events.Count -gt 0) {
        Write-Host "Found $($events.Count) recent USB events - log is working!" -ForegroundColor Green
    } else {
        Write-Host "No events yet - plug in your USB device now to test" -ForegroundColor Yellow
    }
} catch {
    Write-Host "Log just enabled - plug in USB device to generate events" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Done! Next steps:" -ForegroundColor Cyan
Write-Host "  1. Plug in your USB device"
Write-Host "  2. Wait 1 minute"
Write-Host "  3. Check dashboard - you should see USB events"
