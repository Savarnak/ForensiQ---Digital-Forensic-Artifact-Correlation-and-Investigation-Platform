/**
 * D8.1D — Lightweight server availability & bounded cold-start retry helper.
 * Uses /health/live and /health/ready without background keep-alive polling
 * or automatic retries on mutations.
 */

export const AVAILABILITY_STATES = Object.freeze({
  CHECKING: 'CHECKING',
  WAKING: 'WAKING',
  DB_UNAVAILABLE: 'DB_UNAVAILABLE',
  READY: 'READY',
  UNAVAILABLE: 'UNAVAILABLE',
  RATE_LIMITED: 'RATE_LIMITED',
});

export const AVAILABILITY_LABELS = Object.freeze({
  CHECKING: 'Checking server availability',
  WAKING: 'Server may be waking up',
  DB_UNAVAILABLE: 'Database temporarily unavailable',
  READY: 'Ready',
  UNAVAILABLE: 'Server unavailable',
  RATE_LIMITED: 'Rate limited',
});

export function parseRetryAfterMs(headerValue) {
  if (headerValue == null) return null;
  const raw = String(headerValue).trim();
  if (!raw) return null;
  if (/^\d+(\.\d+)?$/.test(raw)) {
    const secs = Number(raw);
    return Number.isFinite(secs) && secs >= 0 ? Math.round(secs * 1000) : null;
  }
  const parsedDate = Date.parse(raw);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(0, parsedDate - Date.now());
  }
  return null;
}

export function classifyAvailabilityFailure({ status, error } = {}) {
  if (status === 429) return AVAILABILITY_STATES.RATE_LIMITED;
  if (status === 503) return AVAILABILITY_STATES.DB_UNAVAILABLE;
  if (status === 502 || status === 504) return AVAILABILITY_STATES.WAKING;
  if (error?.name === 'AbortError' || error?.name === 'TimeoutError') {
    return AVAILABILITY_STATES.WAKING;
  }
  return AVAILABILITY_STATES.UNAVAILABLE;
}

function defaultSleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error('Aborted');
      err.name = 'AbortError';
      reject(err);
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      const err = new Error('Aborted');
      err.name = 'AbortError';
      reject(err);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function fetchWithTimeout(fetchImpl, url, timeoutMs, outerSignal) {
  const controller = new AbortController();
  let timedOut = false;
  const onOuterAbort = () => controller.abort();
  if (outerSignal) {
    if (outerSignal.aborted) {
      const err = new Error('Aborted');
      err.name = 'AbortError';
      throw err;
    }
    outerSignal.addEventListener('abort', onOuterAbort, { once: true });
  }
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    return await fetchImpl(url, {
      method: 'GET',
      credentials: 'include',
      signal: controller.signal,
    });
  } catch (err) {
    if (timedOut) {
      const te = new Error('Request timed out');
      te.name = 'TimeoutError';
      throw te;
    }
    throw err;
  } finally {
    clearTimeout(timer);
    outerSignal?.removeEventListener('abort', onOuterAbort);
  }
}

export async function checkServerAvailabilityWithRetry({
  baseUrl = '/api',
  fetchImpl = fetch,
  signal,
  onStateChange = () => {},
  sleepImpl = defaultSleep,
  nowImpl = () => Date.now(),
  maxWaitMs = 120000,
  baseDelayMs = 2000,
  maxDelayMs = 15000,
  requestTimeoutMs = 10000,
} = {}) {
  const cleanBase = String(baseUrl || '/api').replace(/\/+$/, '');
  const startedAt = nowImpl();
  let attempt = 0;
  let lastState = AVAILABILITY_STATES.CHECKING;
  let lastStatus = null;

  onStateChange(AVAILABILITY_STATES.CHECKING, { attempt: 0, status: null });

  while (true) {
    if (signal?.aborted) {
      return { state: lastState, ready: false, attempts: attempt, cancelled: true, lastStatus };
    }
    attempt += 1;
    let retryAfterMs = null;
    const remainingBefore = maxWaitMs - (nowImpl() - startedAt);
    if (attempt > 1 && remainingBefore <= 0) {
      const terminal = lastState === AVAILABILITY_STATES.WAKING
        ? AVAILABILITY_STATES.UNAVAILABLE
        : lastState;
      onStateChange(terminal, { attempt: attempt - 1, status: lastStatus, exhausted: true });
      return { state: terminal, ready: false, attempts: attempt - 1, cancelled: false, exhausted: true, lastStatus };
    }
    const effReqTimeout = Math.max(500, Math.min(requestTimeoutMs, remainingBefore > 0 ? remainingBefore : requestTimeoutMs));

    try {
      // Step 1: Process liveness (distinguishes gateway/cold-start from DB outage)
      const liveRes = await fetchWithTimeout(fetchImpl, `${cleanBase}/health/live`, effReqTimeout, signal);
      lastStatus = liveRes.status;

      if (!liveRes.ok) {
        retryAfterMs = parseRetryAfterMs(liveRes.headers?.get?.('Retry-After'));
        lastState = classifyAvailabilityFailure({ status: liveRes.status });
      } else {
        // Step 2: Database & schema readiness
        const readyRes = await fetchWithTimeout(fetchImpl, `${cleanBase}/health/ready`, effReqTimeout, signal);
        lastStatus = readyRes.status;

        if (readyRes.ok) {
          onStateChange(AVAILABILITY_STATES.READY, { attempt, status: 200 });
          return { state: AVAILABILITY_STATES.READY, ready: true, attempts: attempt, cancelled: false, lastStatus: 200 };
        }
        retryAfterMs = parseRetryAfterMs(readyRes.headers?.get?.('Retry-After'));
        lastState = readyRes.status === 429
          ? AVAILABILITY_STATES.RATE_LIMITED
          : AVAILABILITY_STATES.DB_UNAVAILABLE;
      }
    } catch (err) {
      if (signal?.aborted) {
        return { state: lastState, ready: false, attempts: attempt, cancelled: true, lastStatus };
      }
      lastStatus = null;
      lastState = classifyAvailabilityFailure({ error: err });
    }

    const elapsed = nowImpl() - startedAt;
    const remaining = maxWaitMs - elapsed;
    if (remaining <= 0) {
      const terminal = lastState === AVAILABILITY_STATES.WAKING
        ? AVAILABILITY_STATES.UNAVAILABLE
        : lastState;
      onStateChange(terminal, { attempt, status: lastStatus, exhausted: true });
      return { state: terminal, ready: false, attempts: attempt, cancelled: false, exhausted: true, lastStatus };
    }

    onStateChange(lastState, { attempt, status: lastStatus, retryAfterMs });

    const expDelay = Math.min(maxDelayMs, baseDelayMs * (2 ** (attempt - 1)));
    const waitMs = Math.min(remaining, retryAfterMs != null ? retryAfterMs : expDelay);
    try {
      await sleepImpl(Math.max(0, waitMs), signal);
    } catch {
      return { state: lastState, ready: false, attempts: attempt, cancelled: true, lastStatus };
    }
  }
}
