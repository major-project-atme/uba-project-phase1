# start-uba.ps1
# Single script to start ALL UBA services.
# Run this ONE file and everything starts automatically.
# Right-click -> Run with PowerShell (as Administrator)
#
# What it starts:
#   1. Docker (MongoDB + log-ingestion-service + mongo-express)
#   2. anomaly-detection-service (Python FastAPI - port 5001)
#   3. alert-service             (Node.js - port 4001)
#   4. notification-service      (Node.js - port 4002)
#   5. report-service            (Node.js - port 4003)
#   6. chatbot-service           (Node.js - port 4004)
#   7. soc-dashboard             (React Vite - port 5173)
#   8. collector-agent           (Node.js - Admin required)

# -------------------------------------------------------
# CONFIGURE THIS PATH — update if your project moved
# -------------------------------------------------------
$ProjectRoot = "D:\study metrial\uba-project-phase1\uba-project"
$AiEngine    = "D:\study metrial\uba-project-phase1\ai-engine"
$Venv        = "$AiEngine\venv311\Scripts\activate.ps1"

# -------------------------------------------------------
# Check we are running as Administrator
# -------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[UBA] Not running as Administrator. Relaunching elevated..." -ForegroundColor Yellow
    Start-Process powershell -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  UBA — Starting All Services" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

Set-Location -Path $ProjectRoot

# -------------------------------------------------------
# 1. Docker — MongoDB + log-ingestion-service + mongo-express
# -------------------------------------------------------
Write-Host "[1/8] Starting Docker services..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot'; docker compose up" -WindowStyle Normal
Start-Sleep -Seconds 8
Write-Host "      Docker started" -ForegroundColor Green

# -------------------------------------------------------
# 2. anomaly-detection-service (Python venv)
# -------------------------------------------------------
Write-Host "[2/8] Starting anomaly-detection-service (port 5001)..." -ForegroundColor Green
$aiCmd = "cd '$AiEngine'; & '$Venv'; `$env:CERT_DATASET_DIR='$AiEngine\anomaly_detection\data\cert_dataset'; uvicorn anomaly_detection.main:app --host 0.0.0.0 --port 5001 --reload"
Start-Process powershell -ArgumentList "-NoExit", "-Command", $aiCmd -WindowStyle Normal
Start-Sleep -Seconds 3
Write-Host "      anomaly-detection-service started" -ForegroundColor Green

# -------------------------------------------------------
# 3. alert-service
# -------------------------------------------------------
Write-Host "[3/8] Starting alert-service (port 4001)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\alert-service'; npm start" -WindowStyle Normal
Start-Sleep -Seconds 2
Write-Host "      alert-service started" -ForegroundColor Green

# -------------------------------------------------------
# 4. notification-service
# -------------------------------------------------------
Write-Host "[4/8] Starting notification-service (port 4002)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\notification-service'; npm start" -WindowStyle Normal
Start-Sleep -Seconds 2
Write-Host "      notification-service started" -ForegroundColor Green

# -------------------------------------------------------
# 5. report-service
# -------------------------------------------------------
Write-Host "[5/8] Starting report-service (port 4003)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\report-service'; npm start" -WindowStyle Normal
Start-Sleep -Seconds 2
Write-Host "      report-service started" -ForegroundColor Green

# -------------------------------------------------------
# 6. chatbot-service
# -------------------------------------------------------
Write-Host "[6/8] Starting chatbot-service (port 4004)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\chatbot-service'; npm start" -WindowStyle Normal
Start-Sleep -Seconds 2
Write-Host "      chatbot-service started" -ForegroundColor Green

# -------------------------------------------------------
# 7. soc-dashboard (React)
# -------------------------------------------------------
Write-Host "[7/8] Starting SOC Dashboard (port 5173)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\soc-dashboard'; npm run dev" -WindowStyle Normal
Start-Sleep -Seconds 2
Write-Host "      SOC Dashboard started" -ForegroundColor Green

# -------------------------------------------------------
# 8. collector-agent (must run as Admin — already elevated)
# -------------------------------------------------------
Write-Host "[8/8] Starting collector-agent (Admin)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$ProjectRoot\collector-agent'; npm start" -WindowStyle Normal
Start-Sleep -Seconds 2
Write-Host "      collector-agent started" -ForegroundColor Green

# -------------------------------------------------------
# Done — open dashboard in browser
# -------------------------------------------------------
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  All 8 services started!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Dashboard:    http://localhost:5173" -ForegroundColor White
Write-Host "  MongoDB UI:   http://localhost:8081" -ForegroundColor White
Write-Host "  Reports PDF:  http://localhost:4003/api/reports/pdf" -ForegroundColor White
Write-Host "  Chatbot:      http://localhost:4004/health" -ForegroundColor White
Write-Host ""
Write-Host "Opening dashboard in browser..." -ForegroundColor Yellow
Start-Sleep -Seconds 5
Start-Process "http://localhost:5173"

Write-Host ""
Write-Host "To STOP all services: close each terminal window" -ForegroundColor Gray
Write-Host "or run: docker compose down (for Docker services)" -ForegroundColor Gray
Write-Host ""
