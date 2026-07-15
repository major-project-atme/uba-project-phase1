# UBA Project — Phase 1: Real Data Collection

This is the first working piece of your insider-threat detection system. It collects
**real** Windows Event Log activity from your own laptop (logins, USB connections, and —
optionally — file access), stores it in MongoDB, and shows it live on a dashboard.

```
your laptop's Windows Event Log
        │
        ▼
  collector-agent      (runs directly on Windows, via PowerShell + Node)
        │  sends JSON over HTTP
        ▼
  log-ingestion-service (runs in Docker, validates + stores)
        │
        ▼
     MongoDB           (runs in Docker)
        │
        ▼
  soc-dashboard         (runs in Docker or locally, shows it live)
```

---

## Part A — One-time setup

### A1. Enable the Windows audit policies (required for USB + file access logs)

Login events are logged by Windows automatically — no setup needed. USB and file access
are **not** logged by default, so we need to turn that on.

1. Press `Win`, type `secpol.msc`, open **Local Security Policy** (must run as Administrator
   — if you don't see this app, you may be on Windows Home edition; see note below).
2. Navigate to: `Security Settings → Advanced Audit Policy Configuration → System Audit Policies → Object Access`
3. Double-click **"Audit Removable Storage"** → check both **Success** and **Failure** → Apply.
4. Double-click **"Audit File System"** → check **Success** → Apply.

> **If you don't have `secpol.msc` (Windows Home edition):** you can still get login + USB
> events through other built-in event IDs without this step — just skip file-access logging
> for now. We can revisit this later; it's not required to get the system working end-to-end.

### A2. Enable file-access auditing on a specific folder (optional, only if you did A1)

Auditing only logs file access on folders you explicitly mark. Pick a test folder you don't
mind being monitored, e.g. `C:\Users\<you>\Documents\monitored-test`:

1. Right-click the folder → **Properties → Security → Advanced**
2. Go to the **Auditing** tab → **Add**
3. Principal: **Everyone**. Type: **Success**. Applies to: **This folder, subfolders and files**
4. Under "Basic permissions" check **Read & execute** and **Write** → OK through all dialogs

### A3. Install dependencies

```bash
# In the log-ingestion-service folder
cd log-ingestion-service
npm install

# In the collector-agent folder
cd ../collector-agent
npm install

# In the soc-dashboard folder
cd ../soc-dashboard
npm install
```

### A4. Create your `.env` files

```bash
# from log-ingestion-service/
copy .env.example .env

# from collector-agent/
copy .env.example .env
```

Open both `.env` files and confirm `INGEST_API_KEY` is the **same value** in both
(`dev_local_api_key_change_me` works fine for local dev — change it to anything you like,
just keep both files matching).

---

## Part B — Running everything

You'll have **3 terminals open** at once. Open each in VS Code's terminal panel (`` Ctrl+` ``,
then click the `+` to open new ones).

### Terminal 1 — Database + Ingestion service (Docker)

From the project root (where `docker-compose.yml` lives):

```bash
docker compose up
```

Wait until you see `[log-ingestion-service] listening on port 4000` in the logs.
Leave this terminal running.

**Verify it's alive:** open `http://localhost:4000/health` in your browser — you should see
`{"status":"ok","service":"log-ingestion-service"}`.

### Terminal 2 — Collector agent (must run as Administrator)

Right-click VS Code → **Run as administrator** (or open a new Admin PowerShell/Terminal),
then:

```bash
cd collector-agent
npm start
```

You should see:
```
[collector] starting. Polling every 1 minute(s). Target: http://localhost:4000/api/logs
[collector] polling Windows Event Log (last 2 min)...
[collector] sent 3 events -> inserted: 3, rejected: 0
```

If you see `inserted: 0` with no events — that's normal on first run if there's been no
recent login/USB activity in the last couple of minutes. Try locking and unlocking your
screen (`Win+L` then log back in) to generate a fresh login event, or plug in a USB drive.

**Important:** this terminal must stay open and running as Administrator — Windows Event
Log (Security log) requires admin rights to read.

### Terminal 3 — Dashboard

```bash
cd soc-dashboard
npm run dev
```

Open the URL it prints (usually `http://localhost:5173`) in your browser.

---

## What you should see

- **Stat strip** at the top: total events ingested, broken down by type
- **Live Activity Stream**: every real event, newest first, refreshing every 5 seconds
- **Log Sources panel**: your machine's hostname, with a green "live" dot if it's sent
  something in the last 3 minutes, and a count of how many events it's sent

To generate fresh test activity right now:
- **Login event:** `Win+L` to lock, then unlock
- **USB event:** plug in any USB drive or phone
- **File event** (if you set up A2): open/save a file inside your monitored test folder

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `docker compose up` fails immediately | Docker Desktop not running | Open Docker Desktop, wait for it to fully start, retry |
| Collector shows `PowerShell execution failed` | Not running as Administrator | Restart terminal/VS Code as Administrator |
| Collector shows `401` from ingestion service | API keys don't match between the two `.env` files | Make sure `INGEST_API_KEY` is identical in both |
| Dashboard shows "Cannot reach log-ingestion-service" | Ingestion service isn't running, or wrong port | Check Terminal 1 is still running, check `http://localhost:4000/health` |
| `inserted: 0, rejected: 0` forever | No new events in the lookback window | Trigger an event (lock/unlock, plug in USB) and wait for next poll cycle |
| No USB/file events ever appear, only logins | Audit policy not enabled (Part A1/A2) | Revisit those steps — login works regardless, others need the policy on |

---

## What's next (not built yet)

This is **Phase 1 only** — real data collection and visibility. Coming next, once you
confirm this is working:

- **Phase 2:** AI engine (`anomaly-detection-service`) — feature engineering + LSTM
  Autoencoder to actually learn your "normal" behaviour and flag deviations
- **Phase 3:** Alerts, severity scoring, SHAP explainability
- **Phase 4:** Telegram notifications, reports, chatbot

We are intentionally not building auth/RBAC yet (the dashboard is open on localhost only,
no login required) — that gets added once we have multiple real consumers of the data that
actually need access control.
