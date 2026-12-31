import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AVAILABILITY_STATES,
  checkServerAvailabilityWithRetry,
  parseRetryAfterMs,
} from './serverAvailability.js';
import { mapAuthError } from './authErrorMapper.js';

function makeRes(status, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (k) => {
        const key = Object.keys(headers).find((h) => h.toLowerCase() === String(k).toLowerCase());
        return key ? headers[key] : null;
      },
    },
  };
}

test('immediately ready backend returns READY in 1 attempt', async () => {
  const states = [];
  const res = await checkServerAvailabilityWithRetry({
    baseUrl: 'http://test/api',
    fetchImpl: async () => makeRes(200),
    onStateChange: (s) => states.push(s),
    sleepImpl: async () => {},
  });
  assert.equal(res.ready, true);
  assert.equal(res.state, AVAILABILITY_STATES.READY);
  assert.equal(res.attempts, 1);
  assert.deepEqual(states, [AVAILABILITY_STATES.CHECKING, AVAILABILITY_STATES.READY]);
});

test('cold start 502 followed by recovery transitions WAKING -> READY', async () => {
  const states = [];
  const seq = [makeRes(502), makeRes(200), makeRes(200)];
  const res = await checkServerAvailabilityWithRetry({
    baseUrl: 'http://test/api',
    fetchImpl: async () => seq.shift(),
    onStateChange: (s) => states.push(s),
    sleepImpl: async () => {},
  });
  assert.equal(res.ready, true);
  assert.equal(res.attempts, 2);
  assert.ok(states.includes(AVAILABILITY_STATES.WAKING));
  assert.equal(states.at(-1), AVAILABILITY_STATES.READY);
});

test('database readiness 503 followed by 200 transitions DB_UNAVAILABLE -> READY', async () => {
  const states = [];
  const seq = [makeRes(200), makeRes(503), makeRes(200), makeRes(200)];
  const res = await checkServerAvailabilityWithRetry({
    baseUrl: 'http://test/api',
    fetchImpl: async () => seq.shift(),
    onStateChange: (s) => states.push(s),
    sleepImpl: async () => {},
  });
  assert.equal(res.ready, true);
  assert.ok(states.includes(AVAILABILITY_STATES.DB_UNAVAILABLE));
  assert.equal(states.at(-1), AVAILABILITY_STATES.READY);
});

test('respects HTTP 429 Retry-After header', async () => {
  const waits = [];
  const seq = [makeRes(429, { 'Retry-After': '7' }), makeRes(200), makeRes(200)];
  const res = await checkServerAvailabilityWithRetry({
    baseUrl: 'http://test/api',
    fetchImpl: async () => seq.shift(),
    sleepImpl: async (ms) => { waits.push(ms); },
  });
  assert.equal(res.ready, true);
  assert.equal(waits[0], 7000);
  assert.equal(parseRetryAfterMs('5'), 5000);
});

test('persistent 502 exhausts retry budget and reports UNAVAILABLE', async () => {
  let fakeNow = 0;
  const res = await checkServerAvailabilityWithRetry({
    baseUrl: 'http://test/api',
    fetchImpl: async () => makeRes(502),
    nowImpl: () => fakeNow,
    sleepImpl: async (ms) => { fakeNow += ms; },
    maxWaitMs: 5000,
    baseDelayMs: 2000,
  });
  assert.equal(res.ready, false);
  assert.equal(res.exhausted, true);
  assert.equal(res.state, AVAILABILITY_STATES.UNAVAILABLE);
});

test('cancellation via AbortController stops retries immediately', async () => {
  const controller = new AbortController();
  const res = await checkServerAvailabilityWithRetry({
    baseUrl: 'http://test/api',
    signal: controller.signal,
    fetchImpl: async () => {
      controller.abort();
      return makeRes(502);
    },
    sleepImpl: async () => {},
  });
  assert.equal(res.ready, false);
  assert.equal(res.cancelled, true);
  assert.equal(res.attempts, 1);
});

test('mapAuthError distinguishes timeout, network, 429, 502, 503, and 401', () => {
  const timeoutErr = Object.assign(new Error('timed out'), { name: 'TimeoutError' });
  assert.match(mapAuthError(timeoutErr), /did not respond in time/i);
  assert.match(mapAuthError(new TypeError('Failed to fetch')), /temporarily unavailable|starting up/i);
  assert.match(mapAuthError(new Error('API request failed (429): slow down')), /too many attempts/i);
  assert.match(mapAuthError(new Error('API request failed (502): bad gateway')), /gateway|waking up/i);
  assert.match(mapAuthError(new Error('API request failed (503): db down')), /database is temporarily unavailable/i);
  assert.match(mapAuthError(new Error('API request failed (401): invalid')), /incorrect username or password/i);
});
