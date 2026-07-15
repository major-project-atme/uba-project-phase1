const ActivityLog = require("../models/ActivityLog");
const { validateLogEvent } = require("../middleware/validateLogEvent");

/**
 * POST /api/logs
 * Accepts a single event OR an array of events (the collector-agent
 * batches events and sends arrays for efficiency).
 */
async function ingestLogs(req, res) {
  const payload = req.body;
  const events = Array.isArray(payload) ? payload : [payload];

  if (events.length === 0) {
    return res.status(400).json({ error: "No events provided" });
  }

  const validEvents = [];
  const rejected = [];

  for (const rawEvent of events) {
    const { error, value } = validateLogEvent(rawEvent);
    if (error) {
      rejected.push({ event: rawEvent, reason: error.details.map((d) => d.message) });
    } else {
      validEvents.push(value);
    }
  }

  let inserted = [];
  const dups = [];
  if (validEvents.length > 0) {
    try {
      inserted = await ActivityLog.insertMany(validEvents, { ordered: false });
    } catch (err) {
      if (err.name === "MongoBulkWriteError" || err.code === 11000) {
        inserted = err.insertedDocs || [];
        if (err.writeErrors) {
          err.writeErrors.forEach((we) => {
            if (we.code === 11000) {
              dups.push(we.op);
            }
          });
        }
      } else {
        throw err;
      }
    }
  }

  const allRejected = [
    ...rejected,
    ...dups.map((d) => ({ event: d, reason: ["Duplicate event already stored in database"] })),
  ];

  return res.status(allRejected.length > 0 ? 207 : 201).json({
    insertedCount: inserted.length,
    rejectedCount: allRejected.length,
    rejected: allRejected,
  });
}

/**
 * GET /api/logs
 * Query params: userId, sourceHost, eventType, from, to, limit, page
 * Used by the SOC dashboard to list/filter recent logs.
 */
async function getLogs(req, res) {
  const { userId, sourceHost, eventType, from, to } = req.query;
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 200);
  const page = Math.max(parseInt(req.query.page, 10) || 1, 1);

  const filter = {};
  if (userId) filter.userId = userId;
  if (sourceHost) filter.sourceHost = sourceHost;
  if (eventType) filter.eventType = eventType;
  if (from || to) {
    filter.eventTimestamp = {};
    if (from) filter.eventTimestamp.$gte = new Date(from);
    if (to) filter.eventTimestamp.$lte = new Date(to);
  }

  const [logs, total] = await Promise.all([
    ActivityLog.find(filter)
      .sort({ eventTimestamp: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .lean(),
    ActivityLog.countDocuments(filter),
  ]);

  return res.status(200).json({
    total,
    page,
    limit,
    logs,
  });
}

/**
 * GET /api/logs/sources
 * Returns a summary of which hosts/collectors have sent logs and when,
 * so the dashboard can answer "where are all the logs coming from".
 */
async function getSources(req, res) {
  const sources = await ActivityLog.aggregate([
    {
      $group: {
        _id: { sourceHost: "$sourceHost", sourceCollector: "$sourceCollector" },
        eventCount: { $sum: 1 },
        firstSeen: { $min: "$eventTimestamp" },
        lastSeen: { $max: "$eventTimestamp" },
        eventTypes: { $addToSet: "$eventType" },
      },
    },
    { $sort: { lastSeen: -1 } },
  ]);

  const formatted = sources.map((s) => ({
    sourceHost: s._id.sourceHost,
    sourceCollector: s._id.sourceCollector,
    eventCount: s.eventCount,
    firstSeen: s.firstSeen,
    lastSeen: s.lastSeen,
    eventTypes: s.eventTypes,
  }));

  return res.status(200).json({ sources: formatted });
}

/**
 * GET /api/logs/stats
 * Quick counts by event type for dashboard summary cards.
 */
async function getStats(req, res) {
  const stats = await ActivityLog.aggregate([
    { $group: { _id: "$eventType", count: { $sum: 1 } } },
  ]);

  const totalCount = stats.reduce((sum, s) => sum + s.count, 0);

  return res.status(200).json({
    totalCount,
    byEventType: stats.map((s) => ({ eventType: s._id, count: s.count })),
  });
}

module.exports = { ingestLogs, getLogs, getSources, getStats };
