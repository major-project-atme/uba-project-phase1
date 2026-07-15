const mongoose = require("mongoose");

/**
 * queryParser.js
 * --------------
 * Parses natural language queries and converts them to MongoDB queries.
 * Rule-based — no LLM needed for the core functionality.
 *
 * Supported query patterns:
 *   "show HIGH alerts for LENOVO"
 *   "what files did LENOVO access today"
 *   "show CRITICAL alerts last 7 days"
 *   "how many alerts this week"
 *   "USB events for LENOVO"
 *   "login activity yesterday"
 *   "summarize alerts"
 *   "who has the highest risk score"
 *   "show open alerts"
 *   "what happened at 2am"
 */

// ---- Intent detection ----
function detectIntent(query) {
  const q = query.toLowerCase();

  if (q.match(/how many|count|total|number of/))           return "COUNT";
  if (q.match(/summar|overview|digest|report/))            return "SUMMARY";
  if (q.match(/who.*high|highest risk|top user|riskiest/)) return "TOP_USERS";
  if (q.match(/alert|threat|flag|anomal/))                 return "ALERTS";
  if (q.match(/file|document|folder|access/))              return "FILE_LOGS";
  if (q.match(/login|logon|unlock|lock|auth/))             return "LOGIN_LOGS";
  if (q.match(/usb|device|flash|drive|pendrive/))          return "USB_LOGS";
  if (q.match(/network|connect|tcp|ip|port/))              return "NETWORK_LOGS";
  if (q.match(/what happen|activity|timeline/))            return "TIMELINE";
  return "ALERTS"; // default
}

// ---- Extract filters from query ----
function extractFilters(query) {
  const q     = query.toLowerCase();
  const filters = {};

  // Severity
  if (q.includes("critical"))            filters.severity = "CRITICAL";
  else if (q.includes("high"))           filters.severity = "HIGH";
  else if (q.includes("medium"))         filters.severity = "MEDIUM";
  else if (q.includes("low"))            filters.severity = "LOW";

  // Status
  if (q.includes("open"))               filters.status = "open";
  else if (q.includes("resolved"))      filters.status = "resolved";
  else if (q.includes("dismissed") || q.includes("false positive")) filters.status = "dismissed";

  // Time window
  const now = new Date();
  if (q.match(/today/)) {
    filters.from = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    filters.to   = now;
  } else if (q.match(/yesterday/)) {
    const yesterday = new Date(now);
    yesterday.setDate(yesterday.getDate() - 1);
    filters.from = new Date(yesterday.getFullYear(), yesterday.getMonth(), yesterday.getDate());
    filters.to   = new Date(filters.from.getTime() + 24 * 60 * 60 * 1000);
  } else if (q.match(/last 7 days|this week|past week/)) {
    filters.from = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    filters.to   = now;
  } else if (q.match(/last 24|past 24/)) {
    filters.from = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    filters.to   = now;
  } else if (q.match(/last 30|this month|past month/)) {
    filters.from = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
    filters.to   = now;
  } else if (q.match(/last hour/)) {
    filters.from = new Date(now.getTime() - 60 * 60 * 1000);
    filters.to   = now;
  } else {
    // Default: last 24 hours
    filters.from = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    filters.to   = now;
  }

  // Hour of day
  const hourMatch = q.match(/at (\d{1,2})(am|pm)?/);
  if (hourMatch) {
    let hour = parseInt(hourMatch[1]);
    if (hourMatch[2] === "pm" && hour !== 12) hour += 12;
    if (hourMatch[2] === "am" && hour === 12) hour = 0;
    filters.atHour = hour;
  }

  // User extraction — look for uppercase words or "for USER" pattern
  const forUserMatch = query.match(/for\s+([A-Z][A-Z0-9_-]+)/);
  const userMatch    = query.match(/\b([A-Z][A-Z0-9_]{2,})\b/g);
  if (forUserMatch) {
    filters.userId = forUserMatch[1];
  } else if (userMatch) {
    // Filter out known non-user words
    const skipWords = ["HIGH", "LOW", "MEDIUM", "CRITICAL", "USB", "TCP", "IP", "SOC", "UBA"];
    const userId = userMatch.find(w => !skipWords.includes(w));
    if (userId) filters.userId = userId;
  }

  return filters;
}

// ---- Query MongoDB based on intent + filters ----
async function queryDatabase(intent, filters) {
  const db = mongoose.connection.db;

  const timeFilter = {};
  if (filters.from || filters.to) {
    timeFilter.$gte = filters.from || new Date(0);
    timeFilter.$lte = filters.to   || new Date();
  }

  switch (intent) {
    case "ALERTS": {
      const match = {};
      if (filters.severity) match.severity = filters.severity;
      if (filters.status)   match.status   = filters.status;
      if (filters.userId)   match.userId   = filters.userId;
      if (Object.keys(timeFilter).length) match.createdAt = timeFilter;

      const alerts = await db.collection("alerts")
        .find(match).sort({ createdAt: -1 }).limit(10).toArray();
      return { type: "alerts", data: alerts, filters };
    }

    case "COUNT": {
      const match = {};
      if (filters.severity) match.severity = filters.severity;
      if (filters.userId)   match.userId   = filters.userId;
      if (Object.keys(timeFilter).length) match.createdAt = timeFilter;

      const count = await db.collection("alerts").countDocuments(match);
      const breakdown = await db.collection("alerts").aggregate([
        { $match: match },
        { $group: { _id: "$severity", count: { $sum: 1 } } },
      ]).toArray();
      return { type: "count", data: { total: count, breakdown }, filters };
    }

    case "SUMMARY": {
      const since = filters.from || new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
      const [bySeverity, byUser, recent] = await Promise.all([
        db.collection("alerts").aggregate([
          { $match: { createdAt: { $gte: since } } },
          { $group: { _id: "$severity", count: { $sum: 1 } } },
        ]).toArray(),
        db.collection("alerts").aggregate([
          { $match: { createdAt: { $gte: since } } },
          { $group: { _id: "$userId", count: { $sum: 1 }, maxRisk: { $max: "$riskScore" } } },
          { $sort: { count: -1 } },
          { $limit: 3 },
        ]).toArray(),
        db.collection("alerts")
          .find({ createdAt: { $gte: since } })
          .sort({ riskScore: -1 })
          .limit(3)
          .toArray(),
      ]);
      return { type: "summary", data: { bySeverity, byUser, recent }, filters };
    }

    case "TOP_USERS": {
      const since = filters.from || new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);
      const topUsers = await db.collection("alerts").aggregate([
        { $match: { createdAt: { $gte: since } } },
        { $group: { _id: "$userId", alertCount: { $sum: 1 }, maxRisk: { $max: "$riskScore" }, severities: { $push: "$severity" } } },
        { $sort: { maxRisk: -1 } },
        { $limit: 5 },
      ]).toArray();
      return { type: "top_users", data: topUsers, filters };
    }

    case "FILE_LOGS":
    case "LOGIN_LOGS":
    case "USB_LOGS":
    case "NETWORK_LOGS":
    case "TIMELINE": {
      const eventTypeMap = {
        FILE_LOGS:    "file_access",
        LOGIN_LOGS:   "login",
        USB_LOGS:     "usb",
        NETWORK_LOGS: "network",
        TIMELINE:     null,
      };
      const match = {};
      const eventType = eventTypeMap[intent];
      if (eventType)      match.eventType = eventType;
      if (filters.userId) match.userId    = filters.userId;
      if (Object.keys(timeFilter).length) match.eventTimestamp = timeFilter;
      if (filters.atHour !== undefined) {
        // Filter by hour — use aggregation
        const logs = await db.collection("activitylogs").aggregate([
          { $match: match },
          { $addFields: { hour: { $hour: "$eventTimestamp" } } },
          { $match: { hour: filters.atHour } },
          { $sort: { eventTimestamp: -1 } },
          { $limit: 15 },
        ]).toArray();
        return { type: "logs", eventType: eventType || "all", data: logs, filters };
      }
      const logs = await db.collection("activitylogs")
        .find(match).sort({ eventTimestamp: -1 }).limit(15).toArray();
      return { type: "logs", eventType: eventType || "all", data: logs, filters };
    }

    default:
      return { type: "unknown", data: [], filters };
  }
}

// ---- Format response into readable text ----
function formatResponse(intent, result) {
  const { type, data, filters } = result;
  const timeDesc = filters.from
    ? `since ${filters.from.toLocaleDateString("en-IN")}`
    : "recently";

  switch (type) {
    case "alerts": {
      if (data.length === 0) {
        return `No alerts found${filters.userId ? ` for ${filters.userId}` : ""} ${timeDesc}.`;
      }
      const lines = [`Found **${data.length}** alert(s) ${filters.userId ? `for ${filters.userId}` : ""} ${timeDesc}:\n`];
      data.slice(0, 5).forEach((a, i) => {
        const time = new Date(a.sessionWindowStart).toLocaleString("en-IN", { timeZone: "Asia/Kolkata", dateStyle: "short", timeStyle: "short" });
        lines.push(`**${i + 1}. ${a.severity}** — ${a.userId} | Score: ${Math.round(a.riskScore)}/100 | ${time}`);
        lines.push(`   ${(a.topReason || "Anomaly detected").slice(0, 120)}`);
        lines.push(`   Status: ${a.status}`);
        lines.push("");
      });
      if (data.length > 5) lines.push(`... and ${data.length - 5} more.`);
      return lines.join("\n");
    }

    case "count": {
      const breakdown = data.breakdown.map(b => `${b._id}: ${b.count}`).join(", ");
      return `Found **${data.total}** alert(s) ${timeDesc}.\nBreakdown: ${breakdown || "none"}`;
    }

    case "summary": {
      const lines = [`**Security Summary** ${timeDesc}:\n`];
      if (data.bySeverity.length > 0) {
        lines.push("**Alerts by severity:**");
        data.bySeverity.forEach(s => lines.push(`  ${s._id}: ${s.count}`));
        lines.push("");
      }
      if (data.byUser.length > 0) {
        lines.push("**Most alerted users:**");
        data.byUser.forEach(u => lines.push(`  ${u._id}: ${u.count} alerts (max risk: ${Math.round(u.maxRisk)}/100)`));
        lines.push("");
      }
      if (data.recent.length > 0) {
        lines.push("**Highest risk alerts:**");
        data.recent.forEach(a => lines.push(`  ${a.severity} — ${a.userId} (${Math.round(a.riskScore)}/100): ${(a.topReason || "").slice(0, 80)}`));
      }
      return lines.join("\n");
    }

    case "top_users": {
      if (data.length === 0) return `No users with alerts found ${timeDesc}.`;
      const lines = [`**Highest risk users** ${timeDesc}:\n`];
      data.forEach((u, i) => {
        lines.push(`**${i + 1}. ${u._id}** — Max Risk: ${Math.round(u.maxRisk)}/100 | Alerts: ${u.alertCount}`);
      });
      return lines.join("\n");
    }

    case "logs": {
      if (data.length === 0) {
        return `No ${result.eventType} activity found${filters.userId ? ` for ${filters.userId}` : ""} ${timeDesc}.`;
      }
      const lines = [`Found **${data.length}** ${result.eventType} event(s)${filters.userId ? ` for ${filters.userId}` : ""} ${timeDesc}:\n`];
      data.slice(0, 8).forEach(log => {
        const time = new Date(log.eventTimestamp).toLocaleTimeString("en-IN");
        const detail = log.eventType === "login"
          ? `${log.details?.success ? "success" : "FAILED"} (${log.details?.logonType || ""})`
          : log.eventType === "file_access"
          ? `${log.details?.action} — ${(log.details?.filePath || "").split("\\").pop()}`
          : log.eventType === "usb"
          ? `${log.details?.action} — ${log.details?.deviceName || log.details?.deviceId || ""}`
          : `${log.details?.destination || ""}`;
        lines.push(`  ${time} | ${log.userId} | ${detail}`);
      });
      return lines.join("\n");
    }

    default:
      return "I did not understand that query. Try: 'show HIGH alerts', 'what files did LENOVO access today', or 'summarize alerts this week'.";
  }
}

async function processQuery(queryText) {
  const intent  = detectIntent(queryText);
  const filters = extractFilters(queryText);
  const result  = await queryDatabase(intent, filters);
  const text    = formatResponse(intent, result);
  return { intent, filters, result, text };
}

module.exports = { processQuery };
