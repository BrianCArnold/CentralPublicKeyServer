using CentralPublicKeyServer.Api.Configuration;

namespace CentralPublicKeyServer.Api.Users;

/// <summary>
/// The domain names this directory answers to: the NetBIOS name used in down-level logon names
/// (<c>CORP\alice</c>) and the UPN suffixes used in user principal names (<c>alice@corp.example.com</c>).
///
/// A qualified name is only accepted when its domain is one of these. That matters: without the
/// check, <c>alice@somewhere-else.example</c> would be quietly treated as a request to sign in
/// as <c>alice</c> here, and a name the directory never issued would resolve to a real account.
/// </summary>
public sealed record DirectoryDomains(
    string? NetBiosName,
    string? DnsName,
    IReadOnlyList<string> AdditionalUpnSuffixes)
{
    /// <summary>No domain configured, so only unqualified login names are understood.</summary>
    public static DirectoryDomains None { get; } = new(null, null, []);

    public static DirectoryDomains From(LdapOptions options) =>
        new(
            NullIfBlank(options.NetBiosDomain),
            NullIfBlank(options.DomainName),
            [.. options.AdditionalUpnSuffixes
                .Select(NullIfBlank)
                .Where(suffix => suffix is not null)
                .Select(suffix => suffix!)]);

    /// <summary>Whether this is the NetBIOS domain name, as used before the backslash.</summary>
    public bool IsNetBiosName(string candidate) =>
        NetBiosName is not null && Matches(candidate, NetBiosName);

    /// <summary>Whether this is a UPN suffix, as used after the @.</summary>
    public bool IsUpnSuffix(string candidate) => CanonicalUpnSuffix(candidate) is not null;

    /// <summary>
    /// The configured spelling of a UPN suffix, or null when it is not one of ours. The
    /// configured spelling is what gets searched for, so that the filter does not depend on how
    /// the person happened to capitalise what they typed.
    /// </summary>
    public string? CanonicalUpnSuffix(string candidate)
    {
        if (DnsName is not null && Matches(candidate, DnsName))
        {
            return DnsName;
        }

        return AdditionalUpnSuffixes.FirstOrDefault(suffix => Matches(candidate, suffix));
    }

    private static bool Matches(string candidate, string configured) =>
        string.Equals(candidate, configured, StringComparison.OrdinalIgnoreCase);

    private static string? NullIfBlank(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
