namespace CentralPublicKeyServer.Api.Contracts;

public sealed record LoginRequest(string Username, string Password);

/// <param name="CanImportFromGitHub">
/// Whether this server offers the GitHub import at all. A server setting rather than anything
/// about this user, but it rides along here because this is the one call the page already makes
/// on load to find out what it may show.
/// </param>
public sealed record CurrentUserResponse(
    string Username,
    string? DisplayName,
    string? Email,
    string PublicKeysUrl,
    bool IsAdministrator,
    IReadOnlyList<AliasResponse> Aliases,
    bool CanImportFromGitHub);

/// <summary>
/// An alternative name the user's keys are served under. Shown to the user but not editable by
/// them; only an administrator can add or remove one.
/// </summary>
public sealed record AliasResponse(string Alias, string PublicKeysUrl);

public sealed record AddKeyRequest(string Name, string PublicKey);

public sealed record UpdateKeyRequest(string? Name, bool? IsEnabled);

public sealed record ImportGitHubKeysRequest(string Username);

/// <summary>
/// One key that was read but not added, and why. Reported rather than passed over in silence:
/// somebody importing six keys and receiving four should be able to see which two are missing
/// without comparing fingerprints by hand.
/// </summary>
/// <param name="Key">The fingerprint when the line could be parsed, otherwise a short description.</param>
public sealed record SkippedKeyResponse(string Key, string Reason);

/// <summary>The outcome of an import, which is a batch and so never simply succeeds or fails.</summary>
public sealed record ImportKeysResponse(
    string Source,
    int Imported,
    IReadOnlyList<KeyResponse> Keys,
    IReadOnlyList<SkippedKeyResponse> Skipped);

public sealed record KeyResponse(
    int Id,
    string Name,
    string KeyType,
    string Fingerprint,
    string? Comment,
    bool IsEnabled,
    DateTime CreatedAtUtc,
    string PublicKey);

/// <summary>One account as the administrative user list shows it.</summary>
public sealed record AdminUserResponse(
    string Username,
    string? DisplayName,
    string? Email,
    bool IsDisabled,
    DateTime? DisabledAtUtc,
    string? DisabledBy,
    int KeyCount,
    int EnabledKeyCount,
    IReadOnlyList<AliasResponse> Aliases,
    DateTime CreatedAtUtc,
    DateTime LastLoginAtUtc);

/// <summary>One account together with its keys, for the administrative detail view.</summary>
public sealed record AdminUserDetailResponse(
    AdminUserResponse User,
    IReadOnlyList<KeyResponse> Keys);

public sealed record UpdateUserRequest(bool? IsDisabled);

public sealed record AddAliasRequest(string Alias);

/// <summary>Shape returned for any handled failure, so the client has one error path.</summary>
public sealed record ErrorResponse(string Message);
