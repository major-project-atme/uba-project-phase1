require("dotenv").config();
const express  = require("express");
const cors     = require("cors");
const morgan   = require("morgan");
const mongoose = require("mongoose");
const alertRoutes = require("./routes/alertRoutes");
const { startScoringWorker } = require("./workers/scoringWorker");

const app  = express();
const PORT = process.env.PORT || 4001;

app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

app.get("/health", (req, res) => {
  res.json({ status: "ok", service: "alert-service" });
});

app.use("/api", alertRoutes);

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

async function start() {
  await mongoose.connect(process.env.MONGO_URI);
  console.log("[alert-service] MongoDB connected");

  app.listen(PORT, () => {
    console.log(`[alert-service] Listening on port ${PORT}`);
  });

  // Start the scoring worker AFTER DB is connected
  startScoringWorker();
}

start().catch(err => {
  console.error("Failed to start alert-service:", err);
  process.exit(1);
});
