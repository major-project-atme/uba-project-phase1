const express = require("express");
const {
  getAlerts, getAlertStats, getAlertById,
  acknowledgeAlert, resolveAlert,
} = require("../controllers/alertController");
const { runScoringCycle } = require("../workers/scoringWorker");

const router = express.Router();

router.get("/alerts/stats",         getAlertStats);
router.get("/alerts",               getAlerts);
router.get("/alerts/:id",           getAlertById);
router.patch("/alerts/:id/acknowledge", acknowledgeAlert);
router.patch("/alerts/:id/resolve",     resolveAlert);

router.post("/alerts/trigger-scoring", async (req, res) => {
  try {
    await runScoringCycle();
    res.status(200).json({ success: true, message: "Scoring cycle completed successfully" });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

module.exports = router;
