using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Ldap;

namespace CentralPublicKeyServer.Api.Users;

/// <summary>
/// Decides who is an administrator. The answer comes only from configuration and the directory,
/// which is the point: nothing this application stores can promote anyone.
/// </summary>
public static class AdministratorPolicy
{
    /// <summary>Role claim value carried by an administrator's session cookie.</summary>
    public const string RoleName = "admin";

    /// <summary>Authorization policy name applied to the whole administrative API.</summary>
    public const string PolicyName = "Administrator";

    public static bool IsAdministrator(AppOptions options, DirectoryUser directoryUser, string username) =>
        directoryUser.IsDirectoryAdministrator || IsNamedInConfiguration(options, username);

    /// <summary>
    /// Whether the configured administrator list names this user. Comparison is on the same
    /// normalised form used everywhere else, so "Brian.Arnold" in a config file still matches.
    /// </summary>
    public static bool IsNamedInConfiguration(AppOptions options, string username) =>
        options.Administrators.Any(candidate =>
            !string.IsNullOrWhiteSpace(candidate)
            && string.Equals(UsernamePolicy.Normalise(candidate), username, StringComparison.Ordinal));
}
