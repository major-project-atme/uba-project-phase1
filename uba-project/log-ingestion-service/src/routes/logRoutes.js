const express = require("express");
const { ingestLogs, getLogs, getSources, getStats } = require("../controllers/logController");
const { requireApiKey } = require("../middleware/requireApiKey");

const router = express.Router();

// Collector-agent → service (requires API key, this is the "real logs in" door)
router.post("/logs", requireApiKey, ingestLogs);

// Dashboard → service (read endpoints; open on local network for now,
// will require analyst JWT once auth-service exists)
router.get("/logs", getLogs);
router.get("/logs/sources", getSources);
router.get("/logs/stats", getStats);

module.exports = router;
