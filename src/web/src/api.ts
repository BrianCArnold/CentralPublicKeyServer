import { ApiError, type CurrentUser, type SshKey } from './types';

function readCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);

  if (init.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }

  // The session lives in a cookie, so every state-changing call has to prove it came from our
  // own page by echoing back the anti-forgery token the server set.
  const token = readCookie('XSRF-TOKEN');
  if (token) {
    headers.set('X-XSRF-TOKEN', token);
  }

  const response = await fetch(path, { ...init, headers, credentials: 'same-origin' });

  if (response.status === 204) {
    return undefined as T;
  }

  const isJson = response.headers.get('content-type')?.includes('application/json') ?? false;
  const payload = isJson ? await response.json() : null;

  if (!response.ok) {
    throw new ApiError(payload?.message ?? `Request failed (${response.status}).`, response.status);
  }

  return payload as T;
}

export const api = {
  getCurrentUser: () => request<CurrentUser>('/api/auth/me'),

  login: (username: string, password: string) =>
    request<CurrentUser>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  logout: () => request<void>('/api/auth/logout', { method: 'POST' }),

  listKeys: () => request<SshKey[]>('/api/keys'),

  addKey: (name: string, publicKey: string) =>
    request<SshKey>('/api/keys', {
      method: 'POST',
      body: JSON.stringify({ name, publicKey }),
    }),

  setKeyEnabled: (id: number, isEnabled: boolean) =>
    request<SshKey>(`/api/keys/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ isEnabled }),
    }),

  deleteKey: (id: number) => request<void>(`/api/keys/${id}`, { method: 'DELETE' }),
};
