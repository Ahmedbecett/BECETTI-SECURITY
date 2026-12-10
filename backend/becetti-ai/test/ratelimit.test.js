"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { consumeAiRequest, getClientAddress } = require("../api/_ratelimit");

function createFakeRedis() {
  const counters = new Map();
  const keysSeen = [];
  const fetchImpl = async (_url, init) => {
    const command = JSON.parse(init.body);
    assert.equal(command[0], "EVAL");
    const keyCount = Number(command[2]);
    const keys = command.slice(3, 3 + keyCount);
    keysSeen.push(...keys);
    const result = keys.map((key) => {
      const count = (counters.get(key) || 0) + 1;
      counters.set(key, count);
      return count;
    });
    return { ok: true, json: async () => ({ result }) };
  };
  return { fetchImpl, keysSeen };
}

const configuredEnv = {
  UPSTASH_REDIS_REST_URL: "https://rate-limit.example.upstash.io",
  UPSTASH_REDIS_REST_TOKEN: "test-only-token",
  BECETTI_AI_IP_PER_MINUTE_LIMIT: "1",
  BECETTI_AI_IP_PER_DAY_LIMIT: "5",
  BECETTI_AI_GLOBAL_PER_MINUTE_LIMIT: "10",
  BECETTI_AI_GLOBAL_PER_DAY_LIMIT: "20"
};

test("shared rate limiter enforces the per-IP quota across requests", async () => {
  const redis = createFakeRedis();
  const request = { headers: { "x-real-ip": "192.0.2.10" } };
  const options = { env: configuredEnv, fetchImpl: redis.fetchImpl, now: () => Date.UTC(2026, 0, 1, 12, 0, 0) };

  const first = await consumeAiRequest(request, options);
  const second = await consumeAiRequest(request, options);

  assert.equal(first.allowed, true);
  assert.equal(second.allowed, false);
  assert.equal(second.available, true);
  assert.ok(second.retryAfter > 0);
  assert.ok(redis.keysSeen.every((key) => !key.includes("192.0.2.10")));
});

test("global quota applies across distinct client addresses", async () => {
  const redis = createFakeRedis();
  const env = { ...configuredEnv, BECETTI_AI_GLOBAL_PER_MINUTE_LIMIT: "1" };
  const options = { env, fetchImpl: redis.fetchImpl, now: () => Date.UTC(2026, 0, 1, 12, 0, 0) };

  const first = await consumeAiRequest({ headers: { "x-real-ip": "192.0.2.10" } }, options);
  const second = await consumeAiRequest({ headers: { "x-real-ip": "192.0.2.11" } }, options);

  assert.equal(first.allowed, true);
  assert.equal(second.allowed, false);
});

test("missing or unavailable shared Redis fails closed", async () => {
  const missing = await consumeAiRequest({ headers: {} }, { env: {} });
  assert.equal(missing.allowed, false);
  assert.equal(missing.configured, false);

  const unavailable = await consumeAiRequest({ headers: {} }, {
    env: configuredEnv,
    fetchImpl: async () => { throw new Error("offline"); }
  });
  assert.equal(unavailable.allowed, false);
  assert.equal(unavailable.available, false);
});

test("client address accepts only syntactically valid IP addresses", () => {
  assert.equal(getClientAddress({ headers: { "x-real-ip": "not-an-ip", "x-forwarded-for": "198.51.100.4, 10.0.0.1" } }), "198.51.100.4");
  assert.equal(getClientAddress({ headers: { "x-real-ip": "bad", "x-forwarded-for": "also-bad" } }), "unknown");
});
