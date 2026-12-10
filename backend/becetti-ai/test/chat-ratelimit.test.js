"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const chat = require("../api/chat");

test("chat route fails closed before calling Gemini when shared Redis is missing", async () => {
  const previous = {
    url: process.env.UPSTASH_REDIS_REST_URL,
    token: process.env.UPSTASH_REDIS_REST_TOKEN,
    geminiKey: process.env.GEMINI_API_KEY
  };
  delete process.env.UPSTASH_REDIS_REST_URL;
  delete process.env.UPSTASH_REDIS_REST_TOKEN;
  process.env.GEMINI_API_KEY = "test-key-not-used";

  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (...args) => {
    calls.push(args);
    throw new Error("Unexpected upstream call");
  };
  const response = {
    headers: {},
    statusCode: 0,
    body: null,
    setHeader(name, value) { this.headers[name] = value; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
    end() { return this; }
  };

  try {
    await chat({ method: "POST", headers: {}, body: { messages: [{ role: "user", content: "hello" }] } }, response);
    assert.equal(response.statusCode, 503);
    assert.equal(response.body.error, "RATE_LIMIT_UNAVAILABLE");
    assert.deepEqual(calls, []);
  } finally {
    globalThis.fetch = originalFetch;
    if (previous.url === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = previous.url;
    if (previous.token === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = previous.token;
    if (previous.geminiKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = previous.geminiKey;
  }
});
