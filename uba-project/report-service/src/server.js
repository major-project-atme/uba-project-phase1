require("dotenv").config();
const express  = require("express");
const cors     = require("cors");
const morgan   = require("morgan");
const mongoose = require("mongoose");
const reportRoutes = require("./routes/reportRoutes");

const app  = express();
const PORT = process.env.PORT || 4003;

app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

app.get("/health", (req, res) => {
  res.json({ status: "ok", service: "report-service" });
});

app.use("/api", reportRoutes);

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

async function start() {
  await mongoose.connect(process.env.MONGO_URI);
  console.log("[report-service] MongoDB connected");
  app.listen(PORT, () => {
    console.log(`[report-service] Listening on port ${PORT}`);
    console.log(`[report-service] PDF:     http://localhost:${PORT}/api/reports/pdf`);
    console.log(`[report-service] CSV:     http://localhost:${PORT}/api/reports/csv`);
    console.log(`[report-service] Summary: http://localhost:${PORT}/api/reports/summary`);
  });
}

start().catch(err => {
  console.error("Failed to start report-service:", err);
  process.exit(1);
});
