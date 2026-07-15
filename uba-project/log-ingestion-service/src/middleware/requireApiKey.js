/**
 * Simple shared-secret check for the ingestion endpoint.
 *
 * This is intentionally lightweight for Phase 1 (no full auth-service yet).
 * The collector-agent sends this key in a header; anything without it,
 * or with the wrong value, is rejected with 401.
 *
 * NOTE: This gets replaced/wrapped by proper service-to-service auth
 * once auth-service exists (see PRD Part 11 - API Contracts, upcoming).
 */
function requireApiKey(req, res, next) {
  const providedKey = req.header("x-api-key");
  const expectedKey = process.env.INGEST_API_KEY;

  if (!expectedKey) {
    // Misconfiguration safety net - never silently allow everything through
    console.error("INGEST_API_KEY is not set on the server. Refusing all requests.");
    return res.status(500).json({ error: "Server misconfiguration" });
  }

  if (!providedKey || providedKey !== expectedKey) {
    return res.status(401).json({ error: "Invalid or missing API key" });
  }

  next();
}

module.exports = { requireApiKey };
