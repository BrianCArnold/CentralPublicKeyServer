export interface CurrentUser {
  username: string;
  displayName: string | null;
  email: string | null;
  publicKeysUrl: string;
}

export interface SshKey {
  id: number;
  name: string;
  keyType: string;
  fingerprint: string;
  comment: string | null;
  isEnabled: boolean;
  createdAtUtc: string;
  publicKey: string;
}

/** Thrown for any non-2xx response, carrying the message the API chose to show the user. */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}
