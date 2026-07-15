# fix-file-auditing.ps1
# Run ONCE in Admin PowerShell to fix file auditing.

$folderPath = "C:\Users\$env:USERNAME\Documents\uba-monitored"

Write-Host "Fixing file audit policy..." -ForegroundColor Cyan

Write-Host "[1/4] Enabling audit policies..."
auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Handle Manipulation" /success:enable | Out-Null
Write-Host "      Done" -ForegroundColor Green

Write-Host "[2/4] Checking folder..."
if (-not (Test-Path $folderPath)) {
    New-Item -ItemType Directory -Path $folderPath -Force | Out-Null
    Write-Host "      Created" -ForegroundColor Green
} else {
    Write-Host "      Exists" -ForegroundColor Green
}

Write-Host "[3/4] Setting audit rules..."
try {
    $acl = Get-Acl -Path $folderPath
    $existingRules = $acl.GetAuditRules($true, $true, [System.Security.Principal.NTAccount])
    foreach ($rule in $existingRules) {
        $acl.RemoveAuditRule($rule) | Out-Null
    }
    $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
    $propag = [System.Security.AccessControl.PropagationFlags]::None
    $audit = [System.Security.AccessControl.AuditFlags]::Success
    $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", $rights, $inherit, $propag, $audit)
    $acl.AddAuditRule($auditRule)
    Set-Acl -Path $folderPath -AclObject $acl
    Write-Host "      FullControl audit rule applied" -ForegroundColor Green
} catch {
    Write-Host "      ERROR: $_" -ForegroundColor Red
}

Write-Host "[4/4] Verifying..."
try {
    $verifyAcl = Get-Acl -Path $folderPath -Audit
    $auditRules = $verifyAcl.GetAuditRules($true, $true, [System.Security.Principal.NTAccount])
    if ($auditRules.Count -gt 0) {
        foreach ($rule in $auditRules) {
            Write-Host "      OK: $($rule.IdentityReference) | $($rule.FileSystemRights) | $($rule.AuditFlags)" -ForegroundColor Green
        }
    } else {
        Write-Host "      WARNING: No audit rules found" -ForegroundColor Yellow
    }
} catch {
    Write-Host "      Could not verify: $_" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Done! Test by creating, editing, and deleting a file in:" -ForegroundColor Cyan
Write-Host $folderPath
