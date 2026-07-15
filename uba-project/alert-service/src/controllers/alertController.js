const Alert = require("../models/Alert");

// GET /api/alerts — list alerts with filters
async function getAlerts(req, res) {
  const {
    severity, status, userId,
    from, to, limit = 50, page = 1,
  } = req.query;

  const filter = {};
  if (severity) filter.severity = severity;
  if (status)   filter.status   = status;
  if (userId)   filter.userId   = userId;
  if (from || to) {
    filter.createdAt = {};
    if (from) filter.createdAt.$gte = new Date(from);
    if (to)   filter.createdAt.$lte = new Date(to);
  }

  const lim  = Math.min(parseInt(limit), 200);
  const skip = (Math.max(parseInt(page), 1) - 1) * lim;

  const [alerts, total] = await Promise.all([
    Alert.find(filter).sort({ createdAt: -1 }).skip(skip).limit(lim).lean(),
    Alert.countDocuments(filter),
  ]);

  return res.status(200).json({ total, page: parseInt(page), limit: lim, alerts });
}

// GET /api/alerts/stats — summary counts for dashboard cards
async function getAlertStats(req, res) {
  const stats = await Alert.aggregate([
    {
      $group: {
        _id: { severity: "$severity", status: "$status" },
        count: { $sum: 1 },
      },
    },
  ]);

  const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0, open: 0 };
  for (const s of stats) {
    const sev = s._id.severity;
    if (summary[sev] !== undefined) summary[sev] += s.count;
    summary.total += s.count;
    if (s._id.status === "open") summary.open += s.count;
  }

  // Recent alerts (last 24h)
  const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const recent   = await Alert.countDocuments({ createdAt: { $gte: since24h } });
  summary.last24h = recent;

  return res.status(200).json(summary);
}

// GET /api/alerts/:id — single alert detail
async function getAlertById(req, res) {
  const alert = await Alert.findById(req.params.id).lean();
  if (!alert) return res.status(404).json({ error: "Alert not found" });
  return res.status(200).json(alert);
}

// PATCH /api/alerts/:id/acknowledge
async function acknowledgeAlert(req, res) {
  const alert = await Alert.findById(req.params.id);
  if (!alert) return res.status(404).json({ error: "Alert not found" });

  alert.status = "acknowledged";
  alert.auditLog.push({
    action:    "acknowledged",
    analystId: req.body.analystId || "analyst",
    note:      req.body.note || "",
  });
  await alert.save();
  return res.status(200).json(alert);
}

// PATCH /api/alerts/:id/resolve
async function resolveAlert(req, res) {
  const alert = await Alert.findById(req.params.id);
  if (!alert) return res.status(404).json({ error: "Alert not found" });

  const { verdict, note, analystId } = req.body;
  alert.status         = verdict === "false_positive" ? "dismissed" : "resolved";
  alert.analystVerdict = verdict || null;
  alert.auditLog.push({
    action:    `resolved_as_${verdict || "resolved"}`,
    analystId: analystId || "analyst",
    note:      note || "",
  });
  await alert.save();
  return res.status(200).json(alert);
}

module.exports = {
  getAlerts,
  getAlertStats,
  getAlertById,
  acknowledgeAlert,
  resolveAlert,
};
