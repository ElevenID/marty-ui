import { resolveApiUrl } from './authApiOrigin';

// Keep the selected tenant a preference only. Every grant comes from a
// fresh membership read. Never replay a write after a newer selection.
async function preferences(method, payload) {
  const url = resolveApiUrl('/v1/me/preferences', import.meta.env.VITE_API_URL);
  const response = await fetch(url, {
    method,
    credentials: 'include',
    cache: 'no-store',
    headers: payload
      ? { Accept: 'application/json', 'Content-Type': 'application/json' }
      : { Accept: 'application/json' },
    body: payload && JSON.stringify(payload),
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail || 'Could not load or save console preferences (HTTP ' + response.status + ')');
  }
  const raw = await response.json();
  return {
    ...raw,
    last_view_mode: raw?.last_view_mode === 'org_admin' ? 'org' : raw?.last_view_mode,
    last_active_org_id: raw?.last_active_org_id ?? null,
  };
}

export function getPreferences() {
  return preferences('GET').catch(() => ({ last_view_mode: 'applicant', last_active_org_id: null }));
}

export function updatePreferences(values) {
  const payload = { ...values };
  if (payload.last_view_mode === 'org') payload.last_view_mode = 'org_admin';
  return preferences('PUT', payload);
}
