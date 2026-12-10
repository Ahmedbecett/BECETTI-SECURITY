"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { getApiKey, setCors } = require("../api/_vtlib");

test("VirusTotal personal request key overrides the server key without reflection", () => {
  const previous = process.env.VIRUSTOTAL_API_KEY;
  process.env.VIRUSTOTAL_API_KEY = "server-key";
  try {
    assert.equal(getApiKey({ headers: { "x-vt-api-key": "  personal-key  " } }), "personal-key");
    assert.equal(getApiKey({ headers: {} }), "server-key");
    assert.equal(getApiKey({ headers: { "x-vt-api-key": " " } }), "server-key");
  } finally {
    if (previous === undefined) delete process.env.VIRUSTOTAL_API_KEY;
    else process.env.VIRUSTOTAL_API_KEY = previous;
  }
});

test("VirusTotal CORS explicitly allows the optional credential header", () => {
  const headers = {};
  setCors({ setHeader: (name, value) => { headers[name] = value; } }, "POST");
  assert.match(headers["Access-Control-Allow-Headers"], /X-VT-API-Key/i);
});

test("file proxy forwards a personal key upstream only for that request and never reflects it", async () => {
  const previousFetch = global.fetch;
  const previousServerKey = process.env.VIRUSTOTAL_API_KEY;
  const personalKey = "personal-secret-not-for-logs-or-response";
  let upstreamApiKey;
  let upstreamUrl;
  process.env.VIRUSTOTAL_API_KEY = "server-fallback-key";
  global.fetch = async (url, options) => {
    upstreamUrl = String(url);
    upstreamApiKey = options.headers["x-apikey"];
    return new Response(JSON.stringify({
      data: {
        attributes: {
          last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 3, undetected: 4, timeout: 0 }
        }
      }
    }), { status: 200, headers: { "content-type": "application/json" } });
  };

  try {
    const route = require("../api/vt-file");
    const response = createResponseRecorder();
    await route({
      method: "POST",
      headers: { "x-vt-api-key": personalKey },
      body: { sha256: "a".repeat(64), fileName: "sample.exe" }
    }, response);

    assert.equal(upstreamUrl, `https://www.virustotal.com/api/v3/files/${"a".repeat(64)}`);
    assert.equal(upstreamApiKey, personalKey);
    assert.equal(response.statusCode, 200);
    assert.equal(JSON.stringify(response.body).includes(personalKey), false);
  } finally {
    global.fetch = previousFetch;
    if (previousServerKey === undefined) delete process.env.VIRUSTOTAL_API_KEY;
    else process.env.VIRUSTOTAL_API_KEY = previousServerKey;
  }
});

function createResponseRecorder() {
  return {
    statusCode: undefined,
    body: undefined,
    headers: {},
    setHeader(name, value) { this.headers[name] = value; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
    end() { return this; }
  };
}
