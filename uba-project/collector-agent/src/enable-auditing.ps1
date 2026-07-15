# enable-auditing.ps1
# Ensures required audit policies and event logs are turned on before
# the collector starts. Must run elevated (called from run-collector.ps1).

Write-Host "[enable-auditing] Enabling Logon audit (success + failure)..."
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null

Write-Host "[enable-auditing] Enabling File System audit (success)..."
auditpol /set /subcategory:"File System" /success:enable | Out-Null

Write-Host "[enable-auditing] Enabling USB operational log..."
wevtutil sl "Microsoft-Windows-DriverFrameworks-UserMode/Operational" /e:true

Write-Host "[enable-auditing] Verifying current state..."
auditpol /get /subcategory:"Logon"
auditpol /get /subcategory:"File System"
$usbState = wevtutil gl "Microsoft-Windows-DriverFrameworks-UserMode/Operational" |
    Select-String "enabled"
Write-Host "[enable-auditing] USB log: $usbState"

Write-Host "[enable-auditing] Done."
