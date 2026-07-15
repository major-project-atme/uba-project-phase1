# AI-Driven User Behavior Analytics (UBA) System

This repository contains the complete implementation of the AI-driven User Behavior Analytics (UBA) system. It is designed to collect real Windows Event Log activity (logins, USB connections, and file access), store the data, analyze it for anomalies using AI, and present the insights on a SOC (Security Operations Center) dashboard along with real-time alerts.

## Project Structure

The project is split into two main directories:

1. **`ai-engine/`**: Contains the Python-based Machine Learning models (LSTM Autoencoder) for detecting anomalous user behaviors. It serves as the `anomaly-detection-service`. Includes the fine-tuning capabilities (`finetune_on_real_data.py`).
2. **`uba-project/`**: Contains all the Node.js microservices, the React dashboard, and the Docker environment for MongoDB.
   - **`collector-agent`**: Runs on Windows to poll event logs and send them to the system.
   - **`log-ingestion-service`**: Receives data, validates it, and stores it in MongoDB.
   - **`alert-service`**: Manages and triggers alerts based on AI engine anomaly scores.
   - **`notification-service`**: Handles sending notifications (e.g., via Telegram).
   - **`report-service`**: Generates downloadable PDF reports for security incidents.
   - **`chatbot-service`**: AI chatbot interface for SOC analysts to query logs.
   - **`soc-dashboard`**: React/Vite-based web interface for live monitoring.
3. **Automated Tasks**:
   - **`setup-monthly-finetune.ps1`**: A PowerShell script that schedules automatic monthly ML model retraining (fine-tuning) on real user behavior data.

---

## How to Run Locally

### Prerequisites
- **Node.js** (v16+)
- **Python** (v3.10+)
- **Docker Desktop** (must be running for MongoDB)
- **Windows OS** (required for the collector agent)

### Step 1: Initial Setup (One-time)
Before running the system for the first time, you need to install the dependencies for all the individual services.

1. Install Python dependencies:
   ```bash
   cd ai-engine
   python -m venv venv311
   .\venv311\Scripts\activate
   pip install -r requirements.txt
   cd ..
   ```
2. Install Node dependencies across microservices:
   ```bash
   cd uba-project/log-ingestion-service && npm install
   cd ../collector-agent && npm install
   cd ../alert-service && npm install
   cd ../notification-service && npm install
   cd ../report-service && npm install
   cd ../chatbot-service && npm install
   cd ../soc-dashboard && npm install
   ```
3. Set up your `.env` files based on the `.env.example` files provided in the respective service directories.

### Step 2: Start All Services

To make starting the services easy, a single PowerShell script is provided at the root of the project: `start-uba.ps1`.

1. Open **File Explorer** to the root folder of this project.
2. Right-click on **`start-uba.ps1`**.
3. Select **"Run with PowerShell"**.
4. The script requires Administrator privileges (needed by the `collector-agent` to read Windows Event Logs). Click **"Yes"** on the Windows UAC prompt.
5. The script will open 8 separate terminal windows and start all Docker containers, microservices, the AI engine, and the frontend dashboard automatically.
6. The dashboard will automatically open in your browser at `http://localhost:5173`.

---

## How to Run/Clone via Git

If you are cloning this repository from a fresh machine, run the following commands in your terminal:

```bash
# Clone the repository
git clone <YOUR_GIT_REPOSITORY_URL>
cd uba-project-phase1

# Follow Step 1 (Initial Setup) above to install dependencies and create .env files
# Finally, run the startup script:
.\start-uba.ps1
```

*(Note: Ensure you do not commit your `.env` files or `node_modules/` folders to Git. A `.gitignore` file has been provided to prevent this).*
