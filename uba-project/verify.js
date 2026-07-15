const http = require('http');
const mongoose = require('./log-ingestion-service/node_modules/mongoose');

const MONGO_URI = process.env.MONGO_URI || "mongodb://uba_admin:uba_dev_password_change_me@localhost:27017/uba_logs?authSource=admin";
const INGEST_API_KEY = "dev_local_api_key_change_me";
const TEST_USER = "test_verification_user";

// Helper to make HTTP requests using Node's native http module (zero dependencies)
function makeRequest(method, url, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const options = {
      method,
      hostname: parsedUrl.hostname,
      port: parsedUrl.port,
      path: parsedUrl.pathname + parsedUrl.search,
      headers: {
        'Content-Type': 'application/json',
        ...headers
      }
    };

    const req = http.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        try {
          const parsed = data ? JSON.parse(data) : null;
          resolve({ statusCode: res.statusCode, body: parsed });
        } catch (e) {
          resolve({ statusCode: res.statusCode, body: data });
        }
      });
    });

    req.on('error', (e) => reject(e));
    if (body) {
      req.write(JSON.stringify(body));
    }
    req.end();
  });
}

async function run() {
  console.log("==================================================");
  console.log("UBA PHASE 3 AUTOMATED VERIFICATION STARTING");
  console.log("==================================================");

  const results = [];
  let dbConnection = null;

  try {
    // 1. Check MongoDB connectivity
    try {
      await mongoose.connect(MONGO_URI);
      dbConnection = mongoose.connection.db;
      results.push({ name: "MongoDB Connectivity", status: "PASS", detail: "Connected to uba_logs database successfully" });
    } catch (err) {
      results.push({ name: "MongoDB Connectivity", status: "FAIL", detail: err.message });
    }

    // 2. Check collections
    if (dbConnection) {
      try {
        const collections = await dbConnection.listCollections().toArray();
        const names = collections.map(c => c.name);
        const hasLogs = names.includes("activitylogs");
        const hasAlerts = names.includes("alerts");
        results.push({
          name: "Database Collections Check",
          status: (hasLogs && hasAlerts) ? "PASS" : "FAIL",
          detail: `activitylogs: ${hasLogs ? 'Exists' : 'Missing'}, alerts: ${hasAlerts ? 'Exists' : 'Missing'}`
        });
      } catch (err) {
        results.push({ name: "Database Collections Check", status: "FAIL", detail: err.message });
      }
    } else {
      results.push({ name: "Database Collections Check", status: "SKIP", detail: "MongoDB not connected" });
    }

    // 3. Health check for Log Ingestion service
    try {
      const res = await makeRequest("GET", "http://localhost:4000/health");
      results.push({
        name: "Log Ingestion Service Health",
        status: (res.statusCode === 200 && res.body.status === "ok") ? "PASS" : "FAIL",
        detail: `Status code: ${res.statusCode}, Body: ${JSON.stringify(res.body)}`
      });
    } catch (err) {
      results.push({ name: "Log Ingestion Service Health", status: "FAIL", detail: err.message });
    }

    // 4. Health check for Anomaly Detection service
    try {
      const res = await makeRequest("GET", "http://localhost:5001/health");
      results.push({
        name: "Anomaly Detection Service Health",
        status: (res.statusCode === 200 && res.body.status === "ok") ? "PASS" : "FAIL",
        detail: `Status code: ${res.statusCode}, Model ready: ${res.body.model_ready}`
      });
    } catch (err) {
      results.push({ name: "Anomaly Detection Service Health", status: "FAIL", detail: err.message });
    }

    // 5. Health check for Alert Service
    try {
      const res = await makeRequest("GET", "http://localhost:4001/health");
      results.push({
        name: "Alert Service Health",
        status: (res.statusCode === 200 && res.body.status === "ok") ? "PASS" : "FAIL",
        detail: `Status code: ${res.statusCode}, Body: ${JSON.stringify(res.body)}`
      });
    } catch (err) {
      results.push({ name: "Alert Service Health", status: "FAIL", detail: err.message });
    }

    // 6. Health check for Notification Service
    try {
      const res = await makeRequest("GET", "http://localhost:4002/health");
      results.push({
        name: "Notification Service Health",
        status: (res.statusCode === 200 && res.body.status === "ok") ? "PASS" : "FAIL",
        detail: `Status code: ${res.statusCode}, Telegram: ${res.body.telegram}`
      });
    } catch (err) {
      results.push({ name: "Notification Service Health", status: "FAIL", detail: err.message });
    }

    // 7. E2E flow testing
    if (dbConnection) {
      try {
        console.log("\n[E2E] Cleaning up previous test data (idempotence)...");
        await dbConnection.collection("activitylogs").deleteMany({ userId: TEST_USER });
        await dbConnection.collection("alerts").deleteMany({ userId: TEST_USER });

        console.log("[E2E] Ingesting anomalous log events...");
        const now = new Date().toISOString();
        const testLogs = [
          {
            userId: TEST_USER,
            sourceHost: "DESKTOP-TEST",
            sourceCollector: "verify-script",
            eventTimestamp: now,
            eventType: "login",
            details: { logonType: "Interactive", success: false }
          },
          {
            userId: TEST_USER,
            sourceHost: "DESKTOP-TEST",
            sourceCollector: "verify-script",
            eventTimestamp: now,
            eventType: "login",
            details: { logonType: "Interactive", success: false }
          },
          {
            userId: TEST_USER,
            sourceHost: "DESKTOP-TEST",
            sourceCollector: "verify-script",
            eventTimestamp: now,
            eventType: "login",
            details: { logonType: "Interactive", success: true }
          },
          {
            userId: TEST_USER,
            sourceHost: "DESKTOP-TEST",
            sourceCollector: "verify-script",
            eventTimestamp: now,
            eventType: "file_access",
            details: { filePath: "C:\\Users\\test\\sensitive.docx", action: "delete" }
          },
          {
            userId: TEST_USER,
            sourceHost: "DESKTOP-TEST",
            sourceCollector: "verify-script",
            eventTimestamp: now,
            eventType: "network",
            details: { destination: "10.0.0.5", protocol: "TCP", bytesTransferred: 50000000, remotePort: 4444, isUnusualPort: true }
          }
        ];

        const ingestRes = await makeRequest("POST", "http://localhost:4000/api/logs", { "x-api-key": INGEST_API_KEY }, testLogs);
        if (ingestRes.statusCode !== 201 && ingestRes.statusCode !== 207) {
          throw new Error(`Ingest failed with status ${ingestRes.statusCode}: ${JSON.stringify(ingestRes.body)}`);
        }

        console.log("[E2E] Triggering scoring cycle...");
        const scoreRes = await makeRequest("POST", "http://localhost:4001/api/alerts/trigger-scoring");
        if (scoreRes.statusCode !== 200) {
          throw new Error(`Scoring trigger failed with status ${scoreRes.statusCode}: ${JSON.stringify(scoreRes.body)}`);
        }

        console.log("[E2E] Fetching resulting alert...");
        const alertFetchRes = await makeRequest("GET", `http://localhost:4001/api/alerts?userId=${TEST_USER}`);
        if (alertFetchRes.statusCode !== 200) {
          throw new Error(`Failed to fetch alerts: ${JSON.stringify(alertFetchRes.body)}`);
        }

        const alerts = alertFetchRes.body.alerts || [];
        if (alerts.length === 0) {
          throw new Error("No alerts generated for the anomalous session window");
        }

        const testAlert = alerts[0];
        console.log(`[E2E] Created alert detected: Severity=${testAlert.severity}, RiskScore=${testAlert.riskScore}`);

        // Validate expected fields in the alert document
        const requiredFields = [
          'riskScore',
          'severity',
          'sessionWindowStart',
          'normalisedAnomalyScore',
          'peerDeviationScore',
          'patternMatchScore',
          'topReason',
          'shapValues'
        ];

        const missingFields = requiredFields.filter(field => testAlert[field] === undefined);

        results.push({
          name: "E2E Alert Generation & Verification",
          status: missingFields.length === 0 ? "PASS" : "FAIL",
          detail: missingFields.length === 0 
            ? `Alert generated with severity ${testAlert.severity} and risk score ${testAlert.riskScore}. All fields verified.` 
            : `Missing expected fields: ${missingFields.join(", ")}`
        });

      } catch (err) {
        results.push({ name: "E2E Alert Generation & Verification", status: "FAIL", detail: err.message });
      } finally {
        console.log("[E2E] Performing post-test cleanup...");
        try {
          await dbConnection.collection("activitylogs").deleteMany({ userId: TEST_USER });
          await dbConnection.collection("alerts").deleteMany({ userId: TEST_USER });
        } catch (e) {
          console.error("Cleanup failed:", e.message);
        }
      }
    } else {
      results.push({ name: "E2E Alert Generation & Verification", status: "SKIP", detail: "MongoDB not connected" });
    }

    // 8. Test Notification Service Test endpoint (mock mode)
    try {
      const res = await makeRequest("POST", "http://localhost:4002/api/notify/test");
      results.push({
        name: "Notification Service Telegram dispatch (Mock)",
        status: (res.statusCode === 200 && res.body.success) ? "PASS" : "FAIL",
        detail: `Status code: ${res.statusCode}, Body: ${JSON.stringify(res.body)}`
      });
    } catch (err) {
      results.push({ name: "Notification Service Telegram dispatch (Mock)", status: "FAIL", detail: err.message });
    }

  } catch (err) {
    console.error("Verification script error:", err);
  } finally {
    if (mongoose.connection.readyState !== 0) {
      await mongoose.disconnect();
    }
  }

  // Generate clear pass/fail summary
  console.log("\n==================================================");
  console.log("VERIFICATION RESULTS SUMMARY");
  console.log("==================================================");
  
  let failed = false;
  results.forEach(res => {
    const statusStr = res.status === "PASS" ? "🟢 PASS" : res.status === "FAIL" ? "🔴 FAIL" : "🟡 SKIP";
    console.log(`[${statusStr}] ${res.name}`);
    console.log(`         Detail: ${res.detail}`);
    if (res.status === "FAIL") {
      failed = true;
    }
  });

  console.log("==================================================");
  if (failed) {
    console.log("❌ VERIFICATION FAILED!");
    console.log("==================================================");
    process.exit(1);
  } else {
    console.log("✅ ALL CHECKS PASSED SUCCESSFULLY!");
    console.log("==================================================");
    process.exit(0);
  }
}

run();
