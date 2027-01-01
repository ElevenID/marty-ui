import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { server } from '@test/mocks/server'
import { http, HttpResponse } from 'msw'

import { getPreferences, updatePreferences } from '../preferencesApi'

describe('preferencesApi', () => {
  beforeEach(() => {
    vi.stubEnv('VITE_API_URL', '');
    vi.clearAllMocks()
  })
  afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); })

  it('falls back on a failed read and sends a partial write exactly once', async () => {
    const requests: unknown[] = []
    server.use(
      http.get('/v1/me/preferences', () => new HttpResponse(null, { status: 503 })),
      http.put('/v1/me/preferences', async ({ request }) => {
        requests.push(await request.json())
        return HttpResponse.json({ detail: 'Unavailable' }, { status: 503 })
      })
    )
    expect(await getPreferences()).toEqual({ last_view_mode: 'applicant', last_active_org_id: null })
    await expect(updatePreferences({ last_active_org_id: null })).rejects.toThrow('Unavailable')
    expect(requests).toEqual([{ last_active_org_id: null }])
  })

  it('disables caching when loading console preferences', async () => {
    // MSW's HTTP transport cannot observe browser-only fetch cache/cookie options.
    const fetchSpy = vi.spyOn(window, 'fetch')

    server.use(
      http.get('/v1/me/preferences', () => {
        return HttpResponse.json({
          last_view_mode: 'applicant',
          last_active_org_id: null,
        })
      })
    )

    const result = await getPreferences()

    expect(result.last_view_mode).toBe('applicant')
    expect(result.last_active_org_id).toBeNull()
    expect(fetchSpy).toHaveBeenCalledWith('/v1/me/preferences', expect.objectContaining({
      credentials: 'include',
      cache: 'no-store',
    }))
  })
})
