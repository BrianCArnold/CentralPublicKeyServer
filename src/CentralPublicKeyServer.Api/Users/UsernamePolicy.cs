using System.Text.RegularExpressions;

namespace CentralPublicKeyServer.Api.Users;

/// <summary>
/// The login name is used in three places that each have their own hazards: an LDAP search
/// filter, a database lookup, and a public URL path segment. Rather than escape for each one
/// separately, names are held to a conservative character set everywhere.
/// </summary>
public static partial class UsernamePolicy
{
    public const int MaxLength = 64;

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex AllowedPattern { get; }

    public static bool IsValid(string? username) =>
        !string.IsNullOrEmpty(username) && AllowedPattern.IsMatch(username);

    /// <summary>Canonical form used for storage and lookup. Directory names are case-insensitive.</summary>
    public static string Normalise(string username) => username.Trim().ToLowerInvariant();
}
