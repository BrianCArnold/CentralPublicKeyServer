namespace CentralPublicKeyServer.Api.Contracts;

public sealed record LoginRequest(string Username, string Password);

public sealed record CurrentUserResponse(
    string Username,
    string? DisplayName,
    string? Email,
    string PublicKeysUrl,
    bool IsAdministrator,
    IReadOnlyList<AliasResponse> Aliases);

/// <summary>
/// An alternative name the user's keys are served under. Shown to the user but not editable by
/// them; only an administrator can add or remove one.
/// </summary>
public sealed record AliasResponse(string Alias, string PublicKeysUrl);

public sealed record AddKeyRequest(string Name, string PublicKey);

public sealed record UpdateKeyRequest(string? Name, bool? IsEnabled);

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
