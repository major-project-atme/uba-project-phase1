# ANTIGRAVITY TASK INSTRUCTIONS
# UBA Project — Phase 3: ML Integration + Alerts + Telegram
#
# READ ALL RULES BEFORE MAKING ANY CHANGES.

==================================================
TASK SUMMARY
==================================================
Create 2 new service folders and update 2 existing files.
Total changes: 4 items.

==================================================
NEGATIVE PROMPTS (NEVER DO THESE)
==================================================

- DO NOT modify log-ingestion-service/ (any file)
- DO NOT modify collector-agent/ (any file)
- DO NOT modify soc-dashboard/src/components/StatStrip.jsx
- DO NOT modify soc-dashboard/src/components/LogStream.jsx
- DO NOT modify soc-dashboard/src/components/SourcesPanel.jsx
- DO NOT modify soc-dashboard/src/services/api.js
- DO NOT modify soc-dashboard/src/index.css
- DO NOT modify soc-dashboard/vite.config.js
- DO NOT modify docker-compose.yml
- DO NOT modify ai-engine/ (any file)
- DO NOT add TypeScript
- DO NOT install any new packages in existing services
- DO NOT hardcode the Telegram token or chat ID anywhere
  except notification-service/.env
- DO NOT create a database for alerts — use the same
  MongoDB instance (same MONGO_URI) as log-ingestion-service

==================================================
CHANGE 1 OF 4 — Create alert-service (new folder)
==================================================

Create this folder and all files inside it:
  alert-service/

FILES TO CREATE:

--- alert-service/package.json ---
[paste content of alert-service/package.json from zip]

--- alert-service/.env.example ---
[paste content of alert-service/.env.example from zip]

--- alert-service/src/models/Alert.js ---
[paste content]

--- alert-service/src/workers/scoringWorker.js ---
[paste content]

--- alert-service/src/controllers/alertController.js ---
[paste content]

--- alert-service/src/routes/alertRoutes.js ---
[paste content]

--- alert-service/src/server.js ---
[paste content]

After creating files, run:
  cd alert-service && npm install

==================================================
CHANGE 2 OF 4 — Create notification-service (new folder)
==================================================

Create this folder and all files:
  notification-service/

FILES TO CREATE:

--- notification-service/package.json ---
[paste content]

--- notification-service/.env ---
[paste content — contains real Telegram credentials]

--- notification-service/src/server.js ---
[paste content]

After creating files, run:
  cd notification-service && npm install

==================================================
CHANGE 3 OF 4 — Add AlertsPanel component to dashboard
==================================================

FILE TO CREATE:
  soc-dashboard/src/components/AlertsPanel.jsx

[paste AlertsPanel.jsx content]

==================================================
CHANGE 4 OF 4 — Replace App.jsx
==================================================

FILE TO REPLACE:
  soc-dashboard/src/App.jsx

REPLACE ENTIRE FILE CONTENT with the new App.jsx
[paste App.jsx content]

==================================================
VERIFICATION CHECKLIST
==================================================

1. alert-service/src/server.js exists
2. alert-service/src/workers/scoringWorker.js exists
3. notification-service/.env contains TELEGRAM_BOT_TOKEN
4. soc-dashboard/src/components/AlertsPanel.jsx exists
5. soc-dashboard/src/App.jsx imports AlertsPanel
6. No existing files were modified except App.jsx

==================================================
HOW TO RUN (4 terminals)
==================================================

Terminal 1 (existing — keep running):
  docker compose up

Terminal 2 (existing — keep running, Admin):
  cd collector-agent && npm start

Terminal 3 — NEW: alert-service
  cd alert-service
  copy .env.example .env
  npm start

Terminal 4 — NEW: notification-service
  cd notification-service
  npm start

Terminal 5 — existing dashboard:
  cd soc-dashboard && npm run dev

Terminal 6 — NEW: anomaly-detection-service
  cd ai-engine
  venv311\Scripts\activate
  $env:CERT_DATASET_DIR="D:\study metrial\uba-project-phase1\ai-engine\anomaly_detection\data\cert_dataset"
  uvicorn anomaly_detection.main:app --host 0.0.0.0 --port 5001 --reload

==================================================
TEST SEQUENCE
==================================================

1. All 6 terminals running
2. Open http://localhost:5173
3. Click "Alerts" tab — should show "No alerts yet"
4. Test Telegram: POST to http://localhost:4002/api/notify/test
   (use Postman or browser fetch)
5. Lock screen (Win+L) then unlock to generate login event
6. Wait 1-2 minutes for scoring cycle
7. Check Alerts tab — if risk score > 31, alert appears
8. Check Telegram — HIGH/CRITICAL alerts send a message
