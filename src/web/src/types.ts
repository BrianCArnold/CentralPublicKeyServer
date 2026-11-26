/** An extra name the same keys are served under. Users see their own; only admins change them. */
export interface UserAlias {
  alias: string;
  publicKeysUrl: string;
}

export interface CurrentUser {
  username: string;
  displayName: string | null;
  email: string | null;
  publicKeysUrl: string;
  isAdministrator: boolean;
  aliases: UserAlias[];
  /** Whether this server offers the GitHub import. A server setting, not a per-user one. */
  canImportFromGitHub: boolean;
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

/** A key that was read during an import but not added, and why. */
export interface SkippedKey {
  key: string;
  reason: string;
}

/** The result of an import, which is a batch and so never simply succeeds or fails. */
export interface ImportResult {
  source: string;
  imported: number;
  keys: SshKey[];
  skipped: SkippedKey[];
}

/** One account as the administration view lists it. */
export interface AdminUser {
  username: string;
  displayName: string | null;
  email: string | null;
  isDisabled: boolean;
  disabledAtUtc: string | null;
  disabledBy: string | null;
  keyCount: number;
  enabledKeyCount: number;
  aliases: UserAlias[];
  createdAtUtc: string;
  lastLoginAtUtc: string;
}

export interface AdminUserDetail {
  user: AdminUser;
  keys: SshKey[];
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
