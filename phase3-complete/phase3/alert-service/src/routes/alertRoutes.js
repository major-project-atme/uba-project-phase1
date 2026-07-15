const express = require("express");
const {
  getAlerts, getAlertStats, getAlertById,
  acknowledgeAlert, resolveAlert,
} = require("../controllers/alertController");

const router = express.Router();

router.get("/alerts/stats",         getAlertStats);
router.get("/alerts",               getAlerts);
router.get("/alerts/:id",           getAlertById);
router.patch("/alerts/:id/acknowledge", acknowledgeAlert);
router.patch("/alerts/:id/resolve",     resolveAlert);

module.exports = router;
