const mongoose = require("mongoose");

/**
 * ActivityLog
 * ------------
 * A single, normalized schema for ALL log types this system ingests:
 * login, file_access, usb, network.
 *
 * Why one schema instead of four separate ones?
 * - Every event shares the same "who/when/where/source" core.
 * - The AI engine (later) needs to read sequences of mixed event types
 *   per user to build a behavioural timeline — much easier from one
 *   collection than joining four.
 * - `details` holds whatever is specific to that event type (e.g. USB
 *   device ID, or file path) without needing a new schema per type.
 */
const activityLogSchema = new mongoose.Schema(
  {
    // Which real log type this is
    eventType: {
      type: String,
      enum: ["login", "file_access", "usb", "network"],
      required: true,
      index: true,
    },

    // Identity of the user this event belongs to.
    // For now this is your Windows username — later tied to auth-service user IDs.
    userId: {
      type: String,
      required: true,
      index: true,
    },

    // Which machine/device produced this event (hostname).
    // Important for the dashboard's "where are logs coming from" view.
    sourceHost: {
      type: String,
      required: true,
      index: true,
    },

    // Where the raw log came from (collector identity).
    sourceCollector: {
      type: String,
      required: true,
      default: "windows-event-log-collector",
    },

    // When the event actually happened (from the OS log), not when we received it.
    eventTimestamp: {
      type: Date,
      required: true,
      index: true,
    },

    // When our service received/stored it (for latency measurement).
    ingestedAt: {
      type: Date,
      default: Date.now,
    },

    // Event-type-specific data. Kept flexible on purpose.
    // login:       { logonType, success, ipAddress }
    // file_access: { filePath, action }
    // usb:         { deviceId, deviceName, action, vendorId }
    // network:     { destination, protocol, bytesTransferred }
    details: {
      type: mongoose.Schema.Types.Mixed,
      required: true,
    },

    // Raw original event ID from Windows Event Log, for traceability/audit.
    rawEventId: {
      type: String,
    },
  },
  {
    timestamps: true, // adds createdAt / updatedAt
  }
);

// Compound index: dashboard will frequently query "this user's events in this time range"
activityLogSchema.index({ userId: 1, eventTimestamp: -1 });
activityLogSchema.index({ sourceHost: 1, eventTimestamp: -1 });

// Compound unique index to prevent duplicate events from the same machine
activityLogSchema.index(
  { rawEventId: 1, sourceHost: 1 },
  { unique: true, partialFilterExpression: { rawEventId: { $exists: true } } }
);

module.exports = mongoose.model("ActivityLog", activityLogSchema);
