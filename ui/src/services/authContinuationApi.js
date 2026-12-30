import { resolveAuthBaseUrl } from './authApiOrigin';
import { safeNavigationDestination } from '../application/routing/safeNavigation';
import { hasAsciiControlCharacters } from '../utils/hasAsciiControlCharacters';

const STATUSES = new Set(['credential_required', 'awaiting_approval', 'ready', 'denied', 'expired']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TIMEOUT_MS = 15_000;

function invalidResponse() {
  const error = new Error('The sign-in response could not be verified. Check its status before continuing.');
  error.code = 'AUTH_CONTINUATION_RESPONSE_INVALID';
  return error;
}

function walletAuthorizationUrl(value, sessionId) {
  if (typeof value !== 'string' || value.length > 8192 || value !== value.trim()
    || hasAsciiControlCharacters(value) || value.includes('\\')) throw invalidResponse();
  try {
    const uri = new URL(value);
    if (uri.protocol !== 'openid4vp:' || uri.hostname !== 'authorize' || uri.port
      || uri.username || uri.password || uri.hash || uri.pathname) throw invalidResponse();
    const parameters = [...uri.searchParams.keys()];
    if (parameters.length !== 2 || !parameters.includes('client_id') || !parameters.includes('request_uri')
      || !uri.searchParams.get('client_id')) throw invalidResponse();
    const request = new URL(uri.searchParams.get('request_uri'));
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(request.hostname);
    if ((request.protocol !== 'https:' && !(request.protocol === 'http:' && loopback))
      || request.username || request.password || request.search || request.hash
      || request.pathname !== `/v1/flows/instances/${sessionId}/request`) throw invalidResponse();
    return value;
  } catch {
    throw invalidResponse();
  }
}

function continuationStatus(value) {
  if (!value || value.schema_version !== 1 || !STATUSES.has(value.status)
    || !Number.isSafeInteger(value.expires_at_unix_ms) || value.expires_at_unix_ms <= 0
    || value.expires_at_unix_ms > 8_640_000_000_000_000
    || (value.verification_session_id !== null && !UUID.test(value.verification_session_id))) throw invalidResponse();
  let authorizationUrl = null;
  if (value.authorization_url !== null) {
    if (value.status !== 'credential_required' || !UUID.test(value.verification_session_id)) throw invalidResponse();
    authorizationUrl = walletAuthorizationUrl(value.authorization_url, value.verification_session_id);
  }
  // Only the pre-session display contract reaches the page. Tokens, identity
  // claims, and any unrelated fields are never retained in browser state.
  return {
    schema_version: 1,
    status: value.status,
    expires_at_unix_ms: value.expires_at_unix_ms,
    authorization_url: authorizationUrl,
    verification_session_id: value.verification_session_id,
  };
}

async function request(path, { method = 'GET', signal } = {}) {
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (signal?.aborted) controller.abort();
  else signal?.addEventListener('abort', abort, { once: true });
  const timeout = setTimeout(abort, TIMEOUT_MS);
  try {
    // The HTTP-only continuation cookie is the sole browser authority. Do not
    // use the session API client, bearer headers, redirect following, or retries.
    const response = await fetch(`${resolveAuthBaseUrl(import.meta.env.VITE_API_URL)}/continuation${path}`, {
      method, signal: controller.signal, credentials: 'include', cache: 'no-store', redirect: 'error',
      headers: { Accept: 'application/json', ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}) },
      ...(method === 'POST' ? { body: '{}' } : {}),
    });
    if (!response.ok) {
      const error = new Error([401, 404, 410].includes(response.status)
        ? 'This sign-in continuation is no longer available. Start sign-in again.'
        : 'Sign-in status is unavailable. Check its status before continuing.');
      error.status = response.status;
      throw error;
    }
    if (path === '/cancel') {
      if (response.status !== 204) throw invalidResponse();
      return null;
    }
    if (!response.headers.get('content-type')?.toLowerCase().startsWith('application/json')) throw invalidResponse();
    const body = await response.text();
    if (body.length > 32_768) throw invalidResponse();
    try { return JSON.parse(body); } catch { throw invalidResponse(); }
  } catch (error) {
    if (controller.signal.aborted && !signal?.aborted) {
      throw new Error('The sign-in request timed out. Check its status before continuing.');
    }
    throw error;
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener('abort', abort);
    controller.abort();
  }
}

export async function getAuthContinuation(options) {
  return continuationStatus(await request('', options));
}

export async function advanceAuthContinuation(options) {
  return continuationStatus(await request('/advance', { ...options, method: 'POST' }));
}

export async function finishAuthContinuation(options) {
  const result = await request('/finish', { ...options, method: 'POST' });
  const redirect = typeof result?.redirect_uri === 'string' && result.redirect_uri.length <= 2048
    ? safeNavigationDestination(result.redirect_uri) : null;
  if (!redirect) throw invalidResponse();
  return { redirect_uri: redirect };
}

export async function cancelAuthContinuation(options) {
  await request('/cancel', { ...options, method: 'POST' });
}
