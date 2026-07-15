const mongoose = require("mongoose");

/**
 * Alert
 * -----
 * Created whenever the anomaly-detection-service flags a session
 * with severity LOW or above.
 *
 * Lifecycle: open → acknowledged → resolved (or dismissed)
 * Analyst actions are immutably logged in the `auditLog` array.
 */
const alertSchema = new mongoose.Schema(
  {
    // Who triggered the alert
    userId:      { type: String, required: true, index: true },
    sourceHost:  { type: String, required: true },

    // When the suspicious session occurred
    sessionWindowStart: { type: Date, required: true },

    // ML scores
    riskScore:              { type: Number, required: true },
    severity:               { type: String, enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"], required: true },
    reconstructionError:    { type: Number },
    normalisedAnomalyScore: { type: Number },
    peerDeviationScore:     { type: Number },
    patternMatchScore:      { type: Number },

    // SHAP explanation
    topReason:  { type: String },
    shapValues: { type: mongoose.Schema.Types.Mixed },

    // Alert lifecycle
    status: {
      type: String,
      enum: ["open", "acknowledged", "resolved", "dismissed"],
      default: "open",
      index: true,
    },

    // Analyst feedback (feeds continuous learning)
    analystVerdict: {
      type: String,
      enum: ["true_positive", "false_positive", null],
      default: null,
    },

    // Notification delivery tracking
    telegramSent: { type: Boolean, default: false },
    emailSent:    { type: Boolean, default: false },

    // Immutable audit log of analyst actions
    auditLog: [
      {
        action:    String,
        analystId: String,
        timestamp: { type: Date, default: Date.now },
        note:      String,
      },
    ],
  },
  { timestamps: true }
);

alertSchema.index({ userId: 1, createdAt: -1 });
alertSchema.index({ severity: 1, status: 1 });
alertSchema.index({ createdAt: -1 });

module.exports = mongoose.model("Alert", alertSchema);
