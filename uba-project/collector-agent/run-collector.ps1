# run-collector.ps1
# Single entry point: elevates if needed, moves to the project folder,
# enables required audit policies/logs, then starts the collector.

$ProjectPath = 'D:\study metrial\uba-project-phase1\uba-project\collector-agent'

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
$isAdmin = $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "[launcher] Not elevated — relaunching as Administrator..."
    $relaunch = "cd '$ProjectPath'; & '$ProjectPath\run-collector.ps1'"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", $relaunch -Verb RunAs
    exit
}

Set-Location -Path $ProjectPath
Write-Host "[launcher] Working directory: $(Get-Location)"

Write-Host "[launcher] Enabling audit policies and USB logging..."
& "$ProjectPath\src\enable-auditing.ps1"

Write-Host "[launcher] Starting collector..."
npm.cmd start
