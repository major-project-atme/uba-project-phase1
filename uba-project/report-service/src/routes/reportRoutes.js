const express = require("express");
const { downloadPDF, downloadCSV, getSummary } = require("../controllers/reportController");
const router = express.Router();

router.get("/reports/pdf",     downloadPDF);
router.get("/reports/csv",     downloadCSV);
router.get("/reports/summary", getSummary);

module.exports = router;
