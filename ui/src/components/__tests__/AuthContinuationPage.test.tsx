import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { BrowserRouter } from 'react-router';
import AuthContinuationPage from '../AuthContinuationPage';
import {
  advanceAuthContinuation, cancelAuthContinuation, finishAuthContinuation, getAuthContinuation,
} from '../../services/authContinuationApi';

vi.mock('../../services/authContinuationApi', () => ({
  advanceAuthContinuation: vi.fn(),
  cancelAuthContinuation: vi.fn(),
  finishAuthContinuation: vi.fn(),
  getAuthContinuation: vi.fn(),
}));
vi.mock('../../application/routing/appHandoff', () => ({ redirectBrowser: vi.fn() }));
vi.mock('../vendor/verification/Oid4vpQrCode', () => ({
  default: () => <span role="img" aria-label="OID4VP QR Code" />,
}));

function progress(overrides = {}) {
  return {
    schema_version: 1,
    status: 'awaiting_approval',
    expires_at_unix_ms: Date.now() + 900_000,
    authorization_url: null,
    verification_session_id: null,
    ...overrides,
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

async function openPage() {
  const view = render(<BrowserRouter><AuthContinuationPage /></BrowserRouter>);
  await act(async () => {});
  return view;
}

async function click(name: string) {
  await act(async () => { fireEvent.click(screen.getByRole('button', { name })); });
}

function visibility(value: DocumentVisibilityState) {
  vi.spyOn(document, 'visibilityState', 'get').mockReturnValue(value);
  act(() => { document.dispatchEvent(new Event('visibilitychange')); });
}

async function elapse(milliseconds: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(milliseconds); });
}

describe('authentication continuation recovery', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-13T12:00:00Z'));
    vi.resetAllMocks();
    window.history.replaceState(null, '', '/auth/continue');
    vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
    const current = progress();
    vi.mocked(getAuthContinuation).mockImplementation(async () => ({ ...current }));
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('keeps an uncertain cancellation explicit without reopening progression or aborting its in-flight request', async () => {
    const cancellation = deferred<void>();
    vi.mocked(getAuthContinuation).mockResolvedValueOnce(progress({
      status: 'credential_required',
      authorization_url: 'openid4vp://authorize?client_id=wallet&request_uri=https%3A%2F%2Fauth.example%2Frequest',
      verification_session_id: '12345678-1234-4234-8234-123456789abc',
    }));
    vi.mocked(cancelAuthContinuation).mockReturnValueOnce(cancellation.promise).mockResolvedValueOnce(undefined);
    await openPage();
    expect(screen.getByRole('link', { name: 'Open credential wallet' })).toBeVisible();

    await click('Cancel sign-in');
    expect(screen.getByRole('button', { name: 'Cancelling sign-in…' })).toBeDisabled();
    expect(screen.queryByRole('link', { name: 'Open credential wallet' })).not.toBeInTheDocument();
    expect(screen.queryByRole('img', { name: 'OID4VP QR Code' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Continue' })).not.toBeInTheDocument();
    await elapse(10_000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(1);
    expect(cancelAuthContinuation).toHaveBeenCalledTimes(1);
    expect(vi.mocked(cancelAuthContinuation).mock.calls[0][0]?.signal?.aborted).toBe(false);

    await act(async () => { cancellation.reject(new Error('Cancellation could not be confirmed.')); });
    expect(screen.getByRole('button', { name: 'Retry cancellation' })).toBeEnabled();
    vi.mocked(getAuthContinuation).mockRejectedValueOnce(Object.assign(new Error('Continuation is missing.'), { status: 401 }));
    await click('Check status');
    expect(screen.getByRole('button', { name: 'Retry cancellation' })).toBeEnabled();

    vi.mocked(getAuthContinuation).mockResolvedValueOnce(progress({ status: 'ready' }));
    await click('Check status');
    expect(screen.queryByRole('button', { name: 'Finish sign-in' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry cancellation' })).toBeEnabled();
    await elapse(10_000);
    expect(cancelAuthContinuation).toHaveBeenCalledTimes(1);
    expect(advanceAuthContinuation).not.toHaveBeenCalled();
    expect(finishAuthContinuation).not.toHaveBeenCalled();

    await click('Retry cancellation');
    expect(cancelAuthContinuation).toHaveBeenCalledTimes(2);
    expect(screen.getByText('Sign-in was cancelled.')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Retry cancellation' })).not.toBeInTheDocument();
  });

  it('resumes visible status reads after a wallet handoff without resetting the polling budget', async () => {
    await openPage();
    await elapse(5000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(2);
    visibility('hidden');
    await elapse(10_000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(2);
    visibility('visible');
    await elapse(4999);
    expect(getAuthContinuation).toHaveBeenCalledTimes(2);
    await elapse(1);
    expect(getAuthContinuation).toHaveBeenCalledTimes(3);
    for (let remaining = 58; remaining > 0; remaining -= 1) await elapse(5000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(61);
    expect(screen.getByText(/Automatic status checks have paused/)).toBeVisible();

    visibility('hidden');
    visibility('visible');
    await elapse(10_000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(61);
    expect(cancelAuthContinuation).not.toHaveBeenCalled();
    expect(advanceAuthContinuation).not.toHaveBeenCalled();
    expect(finishAuthContinuation).not.toHaveBeenCalled();
  });

  it('keeps failed status polling suspended across visibility changes until an explicit read', async () => {
    await openPage();
    vi.mocked(getAuthContinuation).mockRejectedValueOnce(new Error('Status unavailable.'));
    await elapse(5000);
    expect(screen.getByText('Status unavailable.')).toBeVisible();
    visibility('hidden');
    visibility('visible');
    await elapse(10_000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(2);

    await click('Check status');
    await elapse(5000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(4);
  });

  it('does not restart polling when the continuation expires while hidden', async () => {
    vi.mocked(getAuthContinuation).mockResolvedValueOnce(progress({ expires_at_unix_ms: Date.now() + 2000 }));
    await openPage();
    visibility('hidden');
    await elapse(5000);
    visibility('visible');
    await elapse(5000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(1);
    expect(screen.getByText(/This sign-in has expired/)).toBeVisible();
  });

  it('removes paused polling work when the page is unmounted', async () => {
    const view = await openPage();
    visibility('hidden');
    view.unmount();
    visibility('visible');
    await elapse(10_000);
    expect(getAuthContinuation).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });
});
