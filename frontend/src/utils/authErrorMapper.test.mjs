import test from 'node:test';
import assert from 'node:assert/strict';
import {
  mapAuthError,
  validateLoginForm,
  validateRegistrationForm,
} from './authErrorMapper.js';

test('validates missing login fields', () => {
  assert.equal(validateLoginForm({ username: '', password: 'abc' }), 'Please enter your username.');
  assert.equal(validateLoginForm({ username: 'inv', password: '' }), 'Please enter your password.');
  assert.equal(validateLoginForm({ username: 'inv', password: 'abc' }), null);
});

test('maps 401 to enumeration-safe message', () => {
  const msg = mapAuthError(new Error('API request failed (401): Incorrect username or password.'));
  assert.equal(
    msg,
    "Incorrect username or password. If you haven't registered yet, please create an account."
  );
});

test('maps network, 429, 503, session expired, and unexpected errors safely', () => {
  assert.match(mapAuthError(new TypeError('Failed to fetch')), /Unable to connect to the server/);
  assert.match(mapAuthError(new Error('API request failed (429): Rate limit')), /Too many attempts/);
  assert.match(mapAuthError(new Error('API request failed (503): Down')), /temporarily unavailable/);
  assert.match(mapAuthError(null, { sessionExpired: true }), /session has expired/);
  assert.equal(
    mapAuthError(new Error('Internal DB traceback xyz')),
    'Authentication failed. Please try again later.'
  );
});

test('validates registration password policy and confirmation', () => {
  assert.match(
    validateRegistrationForm({ username: 'ab', email: 'a@b.com', password: 'Password!1', confirmPassword: 'Password!1' }),
    /at least 3/
  );
  assert.match(
    validateRegistrationForm({ username: 'analyst', email: 'bad-email', password: 'Password!1', confirmPassword: 'Password!1' }),
    /valid official email/
  );
  assert.match(
    validateRegistrationForm({ username: 'analyst', email: 'a@b.com', password: 'weak', confirmPassword: 'weak' }),
    /8 characters/
  );
  assert.match(
    validateRegistrationForm({ username: 'analyst', email: 'a@b.com', password: 'Password!1', confirmPassword: 'Password!2' }),
    /do not match/
  );
  assert.match(
    validateRegistrationForm({ username: 'Test Investigator', email: 'a@b.com', password: 'Password!1', confirmPassword: 'Password!1' }),
    /cannot contain spaces/
  );
  assert.match(
    validateRegistrationForm({ username: 'bad@user!', email: 'a@b.com', password: 'Password!1', confirmPassword: 'Password!1' }),
    /letters, numbers, underscores/
  );
  assert.match(
    validateRegistrationForm({ username: 'analyst', email: 'a@b.com', password: 'PASSWORD!1', confirmPassword: 'PASSWORD!1' }),
    /lowercase letter/
  );
  assert.equal(
    validateRegistrationForm({ username: 'test_investigator_2026', email: 'testinvestigator@example.com', password: 'TestInvestigator@2026', confirmPassword: 'TestInvestigator@2026' }),
    null
  );
});

test('maps structured 422 username validation safely', () => {
  assert.match(
    mapAuthError(
      new Error("API request failed (422): [{'loc':['body','username'],'type':'string_pattern_mismatch'}]"),
      { mode: 'register' }
    ),
    /no spaces/
  );
});
