namespace CentralPublicKeyServer.Api.Contracts;

public sealed record LoginRequest(string Username, string Password);

public sealed record CurrentUserResponse(
    string Username,
    string? DisplayName,
    string? Email,
    string PublicKeysUrl);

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

/// <summary>Shape returned for any handled failure, so the client has one error path.</summary>
public sealed record ErrorResponse(string Message);
