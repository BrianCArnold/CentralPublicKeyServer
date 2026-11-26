namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>Details read from the directory after a successful bind.</summary>
public sealed record DirectoryUser(
    string Username,
    string? DisplayName,
    string? Email,
    string DistinguishedName,
    /// <summary>True when the account is in the group named by <c>Ldap:AdminGroupDn</c>.</summary>
    bool IsDirectoryAdministrator = false);

public enum LdapAuthenticationStatus
{
    Success,

    /// <summary>The directory rejected the credentials, or the account could not be found.</summary>
    InvalidCredentials,

    /// <summary>The credentials were good but the account is outside the required group.</summary>
    NotAuthorised,

    /// <summary>The directory could not be reached or returned an unexpected error.</summary>
    DirectoryUnavailable,
}

public sealed record LdapAuthenticationResult(LdapAuthenticationStatus Status, DirectoryUser? User)
{
    public static LdapAuthenticationResult Success(DirectoryUser user) =>
        new(LdapAuthenticationStatus.Success, user);

    public static LdapAuthenticationResult Failure(LdapAuthenticationStatus status) =>
        new(status, null);
}

public interface ILdapAuthenticator
{
    Task<LdapAuthenticationResult> AuthenticateAsync(
        string username,
        string password,
        CancellationToken cancellationToken);
}
