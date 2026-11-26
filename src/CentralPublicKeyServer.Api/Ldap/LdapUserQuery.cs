using CentralPublicKeyServer.Api.Configuration;
using CentralPublicKeyServer.Api.Users;

namespace CentralPublicKeyServer.Api.Ldap;

/// <summary>
/// Turns a typed login name into the two strings the directory needs: the filter that finds the
/// account and the name to bind with. Kept apart from <see cref="LdapAuthenticator"/> and free of
/// any connection so the mapping can be checked without a directory to talk to.
/// </summary>
public sealed record LdapUserQuery(string Filter, string BindName)
{
    public static LdapUserQuery For(LoginName login, LdapOptions options)
    {
        var upn = login.ToUpn(options.DomainName);

        // A name typed as a UPN is looked up as a UPN. Anything else — bare, or qualified with
        // the NetBIOS domain — is the account name, which AD matches on sAMAccountName.
        var filter = login.UpnSuffix is not null
            ? Fill(options.UserPrincipalNameFilter, upn!)
            : Fill(options.UserFilter, login.Account);

        return new LdapUserQuery(filter, BuildBindName(login, options, upn));
    }

    /// <summary>
    /// Only used when no lookup account is configured, in which case the application has to
    /// guess a bind name instead of reading the DN out of the directory first.
    /// </summary>
    private static string BuildBindName(LoginName login, LdapOptions options, string? upn) =>
        options.BindDnFormat
            .Replace("{username}", login.Account, StringComparison.Ordinal)
            .Replace("{domain}", options.NetBiosDomain, StringComparison.Ordinal)
            // Falling back to the bare account name keeps a misconfigured DomainName from
            // producing a bind name ending in a stray @.
            .Replace("{upn}", upn ?? login.Account, StringComparison.Ordinal);

    private static string Fill(string template, string value) =>
        template.Replace("{username}", LdapFilterEncoder.Escape(value), StringComparison.Ordinal);
}
