/**
 * Pure authentication error mapping and form validation helpers.
 * Prevents username enumeration, preserves user-friendly actionable guidance,
 * and avoids exposing raw backend stack traces or internal exception text.
 */

export function validateLoginForm({ username, password }) {
  if (!String(username || '').trim()) {
    return 'Please enter your username.';
  }
  if (!String(password || '')) {
    return 'Please enter your password.';
  }
  return null;
}

export function validateRegistrationForm({ username, email, password, confirmPassword }) {
  const u = String(username || '').trim();
  const e = String(email || '').trim();
  const p = String(password || '');
  if (!u) return 'Please enter a username.';
  if (/\s/.test(u)) {
    return 'Username cannot contain spaces. Use letters, numbers, underscores (_), dots (.), or hyphens (-).';
  }
  if (u.length < 3) return 'Username must be at least 3 characters.';
  if (u.length > 50) return 'Username must be at most 50 characters.';
  if (!/^[a-zA-Z0-9_.-]+$/.test(u)) {
    return 'Username may only contain letters, numbers, underscores (_), dots (.), and hyphens (-).';
  }
  if (!e || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) {
    return 'Please enter a valid official email address.';
  }
  if (p.length < 8) return 'Password must be at least 8 characters long.';
  if (!/[a-z]/.test(p)) return 'Password must include at least one lowercase letter.';
  if (!/[A-Z]/.test(p)) return 'Password must include at least one uppercase letter.';
  if (!/[0-9]/.test(p)) return 'Password must include at least one digit.';
  if (!/[^A-Za-z0-9]/.test(p)) return 'Password must include at least one special character.';
  if (confirmPassword !== undefined && p !== String(confirmPassword || '')) {
    return 'Passwords do not match.';
  }
  return null;
}

export function mapAuthError(err, { mode = 'login', sessionExpired = false } = {}) {
  if (sessionExpired) {
    return 'Your session has expired. Please sign in again.';
  }
  const msg = String(err?.message || '').trim();
  const low = msg.toLowerCase();

  // Request timeout (distinct from browser offline error)
  if (err?.name === 'AbortError' || err?.name === 'TimeoutError' || low.includes('timed out')) {
    return 'The server did not respond in time. It may be waking up or busy — please try again shortly.';
  }

  // Network / fetch failure (no HTTP status returned)
  if (
    err?.name === 'TypeError' ||
    low.includes('failed to fetch') ||
    low.includes('networkerror') ||
    low.includes('network request failed')
  ) {
    return 'Unable to connect to the server. It may be temporarily unavailable or starting up — please try again shortly.';
  }

  const statusMatch = msg.match(/\((\d{3})\)/);
  const status = statusMatch ? Number(statusMatch[1]) : null;

  if (status === 401) {
    return "Incorrect username or password. If you haven't registered yet, please create an account.";
  }
  if (status === 403) {
    if (low.includes('deactivated')) {
      return 'This account is deactivated. Contact an administrator.';
    }
    return 'Access denied. You do not have permission to perform this action.';
  }
  if (status === 429) {
    return 'Too many attempts. Please wait a moment and try again.';
  }
  if (status === 502 || status === 504) {
    return 'The server or gateway is temporarily unavailable. It may be waking up — please retry shortly.';
  }
  if (status === 503) {
    return 'The server or database is temporarily unavailable. Please wait a moment and try again.';
  }
  if (status === 400 && mode === 'register') {
    if (low.includes('username already exists')) {
      return 'An account with this username already exists.';
    }
    if (low.includes('email address already exists')) {
      return 'An account with this email address already exists.';
    }
    if (low.includes('password')) {
      return 'Password does not meet security requirements (min 8 chars, 1 uppercase, 1 digit, 1 special).';
    }
    return 'Unable to create account with the provided details. Please review your input.';
  }
  if (status === 422) {
    if (mode === 'register') {
      if (low.includes('username')) {
        if (low.includes('pattern') || low.includes('string_pattern_mismatch')) {
          return 'Username may only contain letters, numbers, underscores (_), dots (.), and hyphens (-) with no spaces.';
        }
        return 'Username must be between 3 and 50 characters.';
      }
      if (low.includes('email')) {
        return 'Please enter a valid official email address.';
      }
      if (low.includes('password')) {
        return 'Password does not meet security requirements (min 8 chars, upper, lower, digit, special).';
      }
      return 'Please check your registration details and try again.';
    }
    return 'Please enter a valid username and password.';
  }
  if (mode === 'register') {
    return 'Unable to create account right now. Please try again later.';
  }
  return 'Authentication failed. Please try again later.';
}
