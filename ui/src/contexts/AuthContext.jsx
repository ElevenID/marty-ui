/**
 * Authentication Context
 *
 * Provides authentication state and methods to the React component tree.
 * Handles user session, capability detection, organization membership, and auth status.
 */

import { createContext, useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { getCurrentUser, initiateLogin, initiateLogout } from '../services/authApi';
import { getMyOrganizations } from '../services/organizationsApi';
import i18n from '../i18n';
import { getPublicEntryCanonicalOrigin } from '../application/routing/publicEntry';
import { exchangeAuthCallbackCode } from '../application/routing/authCallback';
import { LOGOUT_STARTED_EVENT } from '../services/authEvents';
import {
  createEnrichedUser,
  getAuthFlags,
  resolveInteractiveLoginRedirect,
} from '../application/session/authSession';

/**
 * @typedef {Object} User
 * @property {string} user_id - Unique user identifier (OIDC sub)
 * @property {string} email - User email
 * @property {string|null} username - Username
 * @property {string|null} given_name - First name
 * @property {string|null} family_name - Last name
 * @property {string|null} applicant_id - Linked ApplicantRecord ID (if available)
 * @property {string[]} roles - Session roles
 * @property {string|null} organization_id - Selected active organization ID
 * @property {string|null} organization_name - Organization display name
 * @property {Object|null} organization - Raw organization claim
 * @property {Array<{id: string, name: string|null}>} organizations - Organization memberships
 * @property {Object<string, boolean>} capabilities - Normalized capability map
 * @property {Object|null} impersonation - Active admin impersonation context when present
 */

/**
 * @typedef {Object} AuthContextValue
 * @property {User|null} user - Current authenticated user
 * @property {boolean} isAuthenticated - Whether user is authenticated
 * @property {boolean} isLoading - Whether auth state is loading
 * @property {Error|null} authError - Session check failure; never an anonymous authentication decision
 * @property {boolean} isAdministrator - Whether user is a super-administrator
 * @property {boolean} isVendor - Whether user has organization console capabilities
 * @property {boolean} isApplicant - Always true for authenticated users
 * @property {string|null} organizationId - Current organization ID
 * @property {string|null} organizationName - Current organization name
 * @property {Array<{id: string, name: string|null}>} organizations - Organization memberships
 * @property {Object<string, boolean>} capabilities - Current user capabilities
 * @property {function} hasCapability - Capability check helper
 * @property {function} login - Initiate login flow
 * @property {function} logout - Initiate logout flow
 * @property {function} refreshUser - Refresh user info from server
 * @property {function} completeLoginCallback - Share the current callback exchange and session refresh across console remounts
 */

const defaultContextValue = {
  user: null,
  isAuthenticated: false,
  isLoading: true,
  authError: null,
  isAdministrator: false,
  isVendor: false,
  isApplicant: false,
  organizationId: null,
  organizationName: null,
  organizations: [],
  capabilities: {},
  impersonation: null,
  isImpersonating: false,
  hasCapability: () => false,
  login: () => {},
  logout: () => {},
  refreshUser: async () => {},
  completeLoginCallback: async () => { throw new Error('Authentication provider is unavailable.'); },
};

const AuthContext = createContext(defaultContextValue);

function logAuthContextError(message, error) {
  if (import.meta.env?.DEV && import.meta.env?.MODE !== 'test') {
    console.error(message, error);
  }
}

/**
 * Authentication Provider Component
 *
 * Wraps the application and provides authentication context.
 */
export function AuthProvider({ children }) {
  const [confirmedUser, setUser] = useState(null);
  const [isLoading, setIsLoading] = useState(() => !getPublicEntryCanonicalOrigin());
  const [authError, setAuthError] = useState(null);
  const authRequestGeneration = useRef(0);
  const callbackAttempt = useRef(null);
  // Withhold the previous identity and all grants until both reads settle.
  const user = isLoading ? null : confirmedUser;
  const mounted = useRef(true);
  const logoutStarted = useRef(false);

  const refreshUser = useCallback(async () => {
    if (!mounted.current || logoutStarted.current) return undefined;
    const generation = ++authRequestGeneration.current;
    const applies = () => mounted.current && authRequestGeneration.current === generation;
    if (getPublicEntryCanonicalOrigin()) {
      setUser(null);
      setAuthError(null);
      setIsLoading(false);
      return null;
    }
    setIsLoading(true);
    try {
      const result = await getCurrentUser();
      if (!applies()) return undefined;

      let next = null;
      if (result.authenticated && result.user) {
        let memberships = [];
        try {
          memberships = await getMyOrganizations();
        } catch (error) {
          if (!applies()) return undefined;
          logAuthContextError('Error fetching user organizations:', error);
        }
        if (!applies()) return undefined;
        next = createEnrichedUser(result.user, memberships, window.localStorage.getItem('activeOrgId'));
      }
      setUser(next);
      setAuthError(null);
      return next;
    } catch (error) {
      if (!applies()) return undefined;
      logAuthContextError('Error fetching user:', error);
      setUser(null);
      setAuthError(error);
      return null;
    } finally {
      if (applies()) setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    mounted.current = true;
    const stopForLogout = () => {
      logoutStarted.current = true;
      authRequestGeneration.current += 1;
      callbackAttempt.current = null;
    };
    window.addEventListener(LOGOUT_STARTED_EVENT, stopForLogout);
    refreshUser();
    return () => {
      mounted.current = false;
      authRequestGeneration.current += 1;
      window.removeEventListener(LOGOUT_STARTED_EVENT, stopForLogout);
    };
  }, [refreshUser]);

  // Login handler - accepts optional redirect URI string
  // Note: When used as onClick handler, first arg is Event object - we ignore non-string args
  const login = useCallback((redirectUri) => {
    const redirect = resolveInteractiveLoginRedirect(redirectUri);
    const currentLanguage = i18n.language;
    initiateLogin(redirect, currentLanguage);
  }, []);

  // Logout handler
  // Note: do NOT call setUser(null) here. The form POST in initiateLogout() triggers a
  // full page navigation. Calling setUser(null) first causes React Router's ProtectedRoute
  // to redirect to /login before the form navigation completes, cancelling the SSO logout.
  const logout = useCallback(() => {
    initiateLogout();
  }, []);

  // The console subtree remounts when authentication changes. Keep the one-use
  // code exchange and its refresh here so replacement callback pages can await
  // the same operation. Retain only the latest callback route, code and state.
  const completeLoginCallback = useCallback(({ code, state, routeKey }) => {
    const key = JSON.stringify([routeKey, code, state]);
    if (callbackAttempt.current?.key === key) return callbackAttempt.current.promise;

    const attempt = { key, promise: null };
    callbackAttempt.current = attempt;
    const assertCurrent = () => {
      if (!mounted.current || logoutStarted.current || callbackAttempt.current !== attempt) {
        throw new DOMException('The authentication callback changed.', 'AbortError');
      }
    };
    attempt.promise = (async () => {
      await exchangeAuthCallbackCode({ code, state });
      assertCurrent();
      const refreshedUser = await refreshUser();
      assertCurrent();
      if (refreshedUser === undefined) {
        throw new DOMException('The authentication request changed.', 'AbortError');
      }
      const principalId = refreshedUser?.user_id || refreshedUser?.sub || refreshedUser?.id;
      if (!principalId) throw new Error('Authentication could not be confirmed. Please sign in again.');
      return { principalId };
    })();
    return attempt.promise;
  }, [refreshUser]);

  // Computed values - derive role booleans and organization info
  const contextValue = useMemo(() => {
    const { isAdministrator, isVendor, isApplicant, capabilities } = getAuthFlags(user);
    const hasCapability = (capability) => Boolean(capabilities[capability]);
    
    return {
      user,
      isAuthenticated: !!user,
      isLoading,
      authError,
      isAdministrator,
      isVendor,
      isApplicant,
      // Organization info
      organizationId: user?.organization_id || null,
      organizationName: user?.organization_name || null,
      organizations: user?.organizations || [],
      capabilities,
      impersonation: user?.impersonation || null,
      isImpersonating: Boolean(user?.impersonation?.active),
      hasCapability,
      // Actions
      login,
      logout,
      refreshUser,
      completeLoginCallback,
    };
  }, [user, isLoading, authError, login, logout, refreshUser, completeLoginCallback]);

  return (
    <AuthContext.Provider value={contextValue}>
      {children}
    </AuthContext.Provider>
  );
}

export { AuthContext };


