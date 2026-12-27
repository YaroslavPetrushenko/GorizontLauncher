import { invoke } from '@tauri-apps/api/core';

/** Public session information. The session token stays in Rust and the OS credential vault. */
export type SessionInfo = { username: string };

export type LauncherAuthResult = {
  status: string;
  error?: string | null;
  username?: string | null;
};

export type LogoutResult = {
  remoteRevoked: boolean;
  pendingRevoke: boolean;
};

export function loadSession(): Promise<SessionInfo | null> {
  return invoke<SessionInfo | null>('launcher_session');
}

export function loginLauncher(nickname: string, password: string): Promise<LauncherAuthResult> {
  return invoke<LauncherAuthResult>('launcher_auth_login', { nickname, password });
}

export function registerLauncher(nickname: string, password: string): Promise<LauncherAuthResult> {
  return invoke<LauncherAuthResult>('launcher_auth_register', { nickname, password });
}

export function logoutLauncher(): Promise<LogoutResult> {
  return invoke<LogoutResult>('launcher_logout');
}

export function retryPendingLogout(): Promise<void> {
  return invoke<void>('retry_pending_logout');
}

/** Delete tokens/accounts left by launcher versions that used WebView localStorage. Never used for live auth. */
export function removeLegacyWebTokens(): void {
  for (const key of [
    'gorizont-account', 'gorizont-access-token', 'gorizont-refresh-token',
    'gorizont-user-id', 'gorizont-user-nickname', 'gorizont-device-fp',
  ]) {
    try { localStorage.removeItem(key); } catch { /* unavailable storage */ }
  }
}
