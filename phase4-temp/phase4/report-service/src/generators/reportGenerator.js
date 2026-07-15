/**
 * reportGenerator.js
 * ------------------
 * Generates PDF and CSV security incident reports.
 * Uses pdfkit for PDF generation — no external services needed.
 */

const PDFDocument = require("pdfkit");
const { Parser }  = require("json2csv");

// ---- Severity colors for PDF ----
const SEVERITY_COLORS = {
  CRITICAL: "#d64d5e",
  HIGH:     "#d67a4d",
  MEDIUM:   "#d6a84d",
  LOW:      "#5a8c5e",
};

/**
 * Generates a PDF report for a set of alerts.
 * Returns a Buffer containing the PDF bytes.
 */
async function generatePDFReport(reportData) {
  const {
    title       = "UBA Security Incident Report",
    generatedAt = new Date(),
    filters     = {},
    alerts      = [],
    stats       = {},
    activityLogs = [],
  } = reportData;

  return new Promise((resolve, reject) => {
    const doc    = new PDFDocument({ margin: 50, size: "A4" });
    const chunks = [];

    doc.on("data",  chunk => chunks.push(chunk));
    doc.on("end",   ()    => resolve(Buffer.concat(chunks)));
    doc.on("error", err   => reject(err));

    // ---- HEADER ----
    doc.rect(0, 0, doc.page.width, 80).fill("#0a0d12");
    doc.fillColor("#4dd6c4").fontSize(20).font("Helvetica-Bold")
       .text("UBA", 50, 25);
    doc.fillColor("#e8edf4").fontSize(14)
       .text("Insider Threat Detection System", 90, 28);
    doc.fillColor("#8b97a8").fontSize(10)
       .text("Security Incident Report", 90, 48);
    doc.fillColor("#5a6576").fontSize(9)
       .text(`Generated: ${generatedAt.toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })}`, 50, 62);

    doc.moveDown(3);

    // ---- REPORT TITLE ----
    doc.fillColor("#e8edf4").fontSize(16).font("Helvetica-Bold")
       .text(title, 50, 100);

    // ---- FILTER SUMMARY ----
    doc.moveDown(0.5);
    doc.fillColor("#8b97a8").fontSize(10).font("Helvetica");
    const filterParts = [];
    if (filters.userId)   filterParts.push(`User: ${filters.userId}`);
    if (filters.severity) filterParts.push(`Severity: ${filters.severity}`);
    if (filters.from)     filterParts.push(`From: ${new Date(filters.from).toLocaleDateString()}`);
    if (filters.to)       filterParts.push(`To: ${new Date(filters.to).toLocaleDateString()}`);
    if (filterParts.length > 0) {
      doc.text(`Filters applied: ${filterParts.join(" | ")}`);
    }

    doc.moveDown(1);
    doc.moveTo(50, doc.y).lineTo(545, doc.y).stroke("#232a35");
    doc.moveDown(0.5);

    // ---- EXECUTIVE SUMMARY ----
    doc.fillColor("#4dd6c4").fontSize(13).font("Helvetica-Bold")
       .text("Executive Summary");
    doc.moveDown(0.3);

    // Stats grid
    const statItems = [
      { label: "Total Alerts",    value: alerts.length },
      { label: "Critical",        value: stats.CRITICAL || 0 },
      { label: "High",            value: stats.HIGH     || 0 },
      { label: "Medium",          value: stats.MEDIUM   || 0 },
      { label: "Low",             value: stats.LOW      || 0 },
      { label: "Open",            value: stats.open     || 0 },
      { label: "Resolved",        value: stats.resolved || 0 },
      { label: "False Positives", value: stats.false_positive || 0 },
    ];

    const colWidth  = 120;
    const startX    = 50;
    let   currentX  = startX;
    const rowY      = doc.y;

    statItems.forEach((item, i) => {
      if (i > 0 && i % 4 === 0) {
        doc.moveDown(3);
        currentX = startX;
      }
      doc.rect(currentX, rowY + Math.floor(i / 4) * 55, 110, 48)
         .fill("#11161d").stroke("#232a35");
      doc.fillColor("#8b97a8").fontSize(8).font("Helvetica")
         .text(item.label.toUpperCase(), currentX + 8, rowY + Math.floor(i / 4) * 55 + 8, { width: 94 });
      doc.fillColor("#e8edf4").fontSize(20).font("Helvetica-Bold")
         .text(String(item.value), currentX + 8, rowY + Math.floor(i / 4) * 55 + 22);
      currentX += colWidth;
    });

    doc.moveDown(5);
    doc.moveTo(50, doc.y).lineTo(545, doc.y).stroke("#232a35");
    doc.moveDown(0.5);

    // ---- ALERTS SECTION ----
    doc.fillColor("#4dd6c4").fontSize(13).font("Helvetica-Bold")
       .text("Alert Details");
    doc.moveDown(0.5);

    if (alerts.length === 0) {
      doc.fillColor("#8b97a8").fontSize(10).font("Helvetica")
         .text("No alerts found for the selected filters.");
    } else {
      alerts.forEach((alert, index) => {
        // Check if we need a new page
        if (doc.y > 680) doc.addPage();

        const severityColor = SEVERITY_COLORS[alert.severity] || "#8b97a8";
        const alertY = doc.y;

        // Alert card background
        doc.rect(50, alertY, 495, 90).fill("#11161d").stroke("#232a35");

        // Severity badge
        doc.rect(50, alertY, 8, 90).fill(severityColor);

        // Alert number and severity
        doc.fillColor(severityColor).fontSize(9).font("Helvetica-Bold")
           .text(`${alert.severity}`, 65, alertY + 8);
        doc.fillColor("#e8edf4").fontSize(11).font("Helvetica-Bold")
           .text(`Alert #${index + 1} — ${alert.userId}`, 65, alertY + 20);

        // Risk score
        doc.fillColor(severityColor).fontSize(18).font("Helvetica-Bold")
           .text(`${Math.round(alert.riskScore)}`, 490, alertY + 10, { align: "right", width: 50 });
        doc.fillColor("#5a6576").fontSize(8).font("Helvetica")
           .text("/ 100", 490, alertY + 32, { align: "right", width: 50 });

        // Time
        const alertTime = new Date(alert.sessionWindowStart).toLocaleString("en-IN", {
          timeZone: "Asia/Kolkata", dateStyle: "medium", timeStyle: "short",
        });
        doc.fillColor("#8b97a8").fontSize(9).font("Helvetica")
           .text(`Session: ${alertTime}`, 65, alertY + 38);

        // Reason
        const reason = (alert.topReason || "Behavioural anomaly detected").slice(0, 200);
        doc.fillColor("#8b97a8").fontSize(8.5).font("Helvetica")
           .text(`Reason: ${reason}`, 65, alertY + 52, { width: 410 });

        // Status
        doc.fillColor("#5a6576").fontSize(8).font("Helvetica")
           .text(`Status: ${alert.status || "open"}  |  Created: ${new Date(alert.createdAt).toLocaleDateString()}`,
                 65, alertY + 75);

        doc.moveDown(0.3);

        // SHAP values if available
        if (alert.shapValues && alert.shapValues.length > 0 && doc.y < 650) {
          doc.moveDown(0.2);
          doc.fillColor("#5a6576").fontSize(8).font("Helvetica")
             .text("Top contributing factors: " +
               alert.shapValues.slice(0, 3)
                 .map(s => `${s.feature} (${(s.contribution * 100).toFixed(0)}%)`)
                 .join(", "),
               65, doc.y);
        }

        doc.moveDown(1.2);
      });
    }

    // ---- ACTIVITY LOG SECTION ----
    if (activityLogs.length > 0) {
      if (doc.y > 600) doc.addPage();
      doc.moveDown(0.5);
      doc.moveTo(50, doc.y).lineTo(545, doc.y).stroke("#232a35");
      doc.moveDown(0.5);
      doc.fillColor("#4dd6c4").fontSize(13).font("Helvetica-Bold")
         .text("Recent Activity Log");
      doc.moveDown(0.5);

      // Table header
      doc.rect(50, doc.y, 495, 18).fill("#161c25");
      doc.fillColor("#5a6576").fontSize(8).font("Helvetica-Bold")
         .text("TYPE",      55,  doc.y + 5)
         .text("USER",      115, doc.y + 5)
         .text("DETAIL",    200, doc.y + 5)
         .text("TIME",      430, doc.y + 5);
      doc.moveDown(1.2);

      activityLogs.slice(0, 30).forEach((log, i) => {
        if (doc.y > 750) doc.addPage();
        const rowY = doc.y;
        if (i % 2 === 0) doc.rect(50, rowY - 2, 495, 14).fill("#11161d");
        const detail = log.eventType === "login"
          ? `${log.details?.success ? "success" : "failed"} · ${log.details?.ipAddress || ""}`
          : log.eventType === "file_access"
          ? `${log.details?.action} · ${(log.details?.filePath || "").slice(-40)}`
          : log.eventType === "usb"
          ? `${log.details?.action} · ${log.details?.deviceName || ""}`
          : `${log.details?.destination || ""}`;

        doc.fillColor("#8b97a8").fontSize(8).font("Helvetica")
           .text(log.eventType,  55,  rowY, { width: 55 })
           .text(log.userId,     115, rowY, { width: 80 })
           .text(detail.slice(0, 45), 200, rowY, { width: 225 })
           .text(new Date(log.eventTimestamp).toLocaleTimeString(), 430, rowY, { width: 110 });
        doc.moveDown(0.55);
      });
    }

    // ---- FOOTER ----
    const range = doc.bufferedPageRange();
    for (let i = 0; i < range.count; i++) {
      doc.switchToPage(range.start + i);
      doc.rect(0, doc.page.height - 30, doc.page.width, 30).fill("#0a0d12");
      doc.fillColor("#5a6576").fontSize(8).font("Helvetica")
         .text(
           `UBA Insider Threat Detection System  |  Confidential  |  Page ${i + 1} of ${range.count}`,
           50, doc.page.height - 18, { align: "center", width: doc.page.width - 100 }
         );
    }

    doc.end();
  });
}

/**
 * Generates a CSV export of alerts.
 * Returns a string of CSV content.
 */
function generateCSVReport(alerts) {
  if (alerts.length === 0) return "No alerts found";

  const fields = [
    { label: "Alert ID",      value: "_id"                 },
    { label: "User",          value: "userId"              },
    { label: "Severity",      value: "severity"            },
    { label: "Risk Score",    value: "riskScore"           },
    { label: "Status",        value: "status"              },
    { label: "Reason",        value: "topReason"           },
    { label: "Session Time",  value: row => new Date(row.sessionWindowStart).toISOString() },
    { label: "Created At",    value: row => new Date(row.createdAt).toISOString()          },
    { label: "Source Host",   value: "sourceHost"          },
    { label: "Analyst Verdict", value: "analystVerdict"   },
    { label: "Anomaly Score", value: "normalisedAnomalyScore" },
    { label: "Peer Score",    value: "peerDeviationScore"  },
    { label: "Pattern Score", value: "patternMatchScore"   },
  ];

  const parser = new Parser({ fields });
  return parser.parse(alerts);
}

module.exports = { generatePDFReport, generateCSVReport };
