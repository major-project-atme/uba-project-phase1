const mongoose = require("mongoose");
const { generatePDFReport, generateCSVReport } = require("../generators/reportGenerator");

/**
 * GET /api/reports/pdf
 * Query params: userId, severity, from, to, status
 * Returns a downloadable PDF report
 */
async function downloadPDF(req, res) {
  try {
    const { userId, severity, from, to, status } = req.query;
    const db = mongoose.connection.db;

    // Build alert filter
    const alertFilter = {};
    if (userId)   alertFilter.userId   = userId;
    if (severity) alertFilter.severity = severity;
    if (status)   alertFilter.status   = status;
    if (from || to) {
      alertFilter.createdAt = {};
      if (from) alertFilter.createdAt.$gte = new Date(from);
      if (to)   alertFilter.createdAt.$lte = new Date(to);
    }

    // Fetch alerts
    const alerts = await db.collection("alerts")
      .find(alertFilter)
      .sort({ createdAt: -1 })
      .limit(100)
      .toArray();

    // Fetch recent activity logs for the user
    const logFilter = {};
    if (userId) logFilter.userId = userId;
    if (from || to) {
      logFilter.eventTimestamp = {};
      if (from) logFilter.eventTimestamp.$gte = new Date(from);
      if (to)   logFilter.eventTimestamp.$lte = new Date(to);
    }

    const activityLogs = await db.collection("activitylogs")
      .find(logFilter)
      .sort({ eventTimestamp: -1 })
      .limit(50)
      .toArray();

    // Compute stats
    const stats = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, open: 0, resolved: 0, false_positive: 0 };
    for (const alert of alerts) {
      if (stats[alert.severity] !== undefined) stats[alert.severity]++;
      if (alert.status === "open")             stats.open++;
      if (alert.status === "resolved")         stats.resolved++;
      if (alert.analystVerdict === "false_positive") stats.false_positive++;
    }

    // Build report title
    const titleParts = ["Security Incident Report"];
    if (userId) titleParts.push(`— User: ${userId}`);
    if (from && to) {
      titleParts.push(`(${new Date(from).toLocaleDateString()} to ${new Date(to).toLocaleDateString()})`);
    }

    const pdfBuffer = await generatePDFReport({
      title:        titleParts.join(" "),
      generatedAt:  new Date(),
      filters:      { userId, severity, from, to, status },
      alerts,
      stats,
      activityLogs,
    });

    const filename = `UBA-Report-${userId || "all"}-${Date.now()}.pdf`;
    res.setHeader("Content-Type",        "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.send(pdfBuffer);

  } catch (err) {
    console.error("[report-service] PDF generation failed:", err);
    res.status(500).json({ error: err.message });
  }
}

/**
 * GET /api/reports/csv
 * Same query params as PDF — returns CSV download
 */
async function downloadCSV(req, res) {
  try {
    const { userId, severity, from, to, status } = req.query;
    const db = mongoose.connection.db;

    const filter = {};
    if (userId)   filter.userId   = userId;
    if (severity) filter.severity = severity;
    if (status)   filter.status   = status;
    if (from || to) {
      filter.createdAt = {};
      if (from) filter.createdAt.$gte = new Date(from);
      if (to)   filter.createdAt.$lte = new Date(to);
    }

    const alerts = await db.collection("alerts")
      .find(filter)
      .sort({ createdAt: -1 })
      .limit(1000)
      .toArray();

    const csv      = generateCSVReport(alerts);
    const filename = `UBA-Alerts-${userId || "all"}-${Date.now()}.csv`;

    res.setHeader("Content-Type",        "text/csv");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.send(csv);

  } catch (err) {
    console.error("[report-service] CSV generation failed:", err);
    res.status(500).json({ error: err.message });
  }
}

/**
 * GET /api/reports/summary
 * Returns a JSON summary of the last 30 days for the dashboard
 */
async function getSummary(req, res) {
  try {
    const db    = mongoose.connection.db;
    const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);

    const [alertStats, topUsers, recentAlerts] = await Promise.all([
      // Alert counts by severity
      db.collection("alerts").aggregate([
        { $match: { createdAt: { $gte: since } } },
        { $group: { _id: "$severity", count: { $sum: 1 } } },
      ]).toArray(),

      // Top 5 most-alerted users
      db.collection("alerts").aggregate([
        { $match: { createdAt: { $gte: since } } },
        { $group: { _id: "$userId", alertCount: { $sum: 1 }, maxRisk: { $max: "$riskScore" } } },
        { $sort: { alertCount: -1 } },
        { $limit: 5 },
      ]).toArray(),

      // 10 most recent alerts
      db.collection("alerts")
        .find({ createdAt: { $gte: since } })
        .sort({ createdAt: -1 })
        .limit(10)
        .toArray(),
    ]);

    res.status(200).json({
      period:        "last_30_days",
      alertStats,
      topUsers,
      recentAlerts,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}

module.exports = { downloadPDF, downloadCSV, getSummary };
