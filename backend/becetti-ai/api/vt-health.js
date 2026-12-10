// Real, non-faked health check for the VirusTotal proxy: confirms the
// request has a usable personal key or the server has VIRUSTOTAL_API_KEY
// configured, then checks whether VirusTotal accepts that key with one real,
// cheap, read-only lookup (the SHA-256 of an empty file — a constant, not a
// secret). Never reports "configured"/"reachable" without actually checked.
const { getApiKey, vtFetch } = require("./_vtlib");
const { guard } = require("./_security");

// SHA-256 of a zero-byte file. Used only to probe that the key is accepted;
// a 404 ("no report for this hash") still proves the key itself is valid.
const PROBE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

module.exports = async (req, res) => {
  // Health probe: generous budget, methods "*" (same behaviour as before).
  if (!guard(req, res, { methods: "*", bucket: "vt-health", limit: 60 })) return;

  const apiKey = getApiKey(req);
  if (!apiKey) {
    res.status(200).json({ configured: false, virusTotalReachable: false });
    return;
  }

  try {
    const result = await vtFetch(apiKey, `/files/${PROBE_SHA256}`);
    const keyValid = result.status !== 401 && result.status !== 403;
    res.status(200).json({
      configured: true,
      virusTotalReachable: keyValid,
      httpStatus: result.status
    });
  } catch (err) {
    res.status(200).json({ configured: true, virusTotalReachable: false, error: String((err && err.message) || err) });
  }
};
