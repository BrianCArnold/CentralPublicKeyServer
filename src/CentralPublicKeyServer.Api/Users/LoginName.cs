using System.Diagnostics.CodeAnalysis;

namespace CentralPublicKeyServer.Api.Users;

/// <summary>
/// A login name as somebody typed it, taken apart into the account name and the domain it was
/// qualified with. Active Directory accepts an account under several spellings and so does this
/// application:
///
/// <list type="bullet">
/// <item><c>alice</c> — the bare sAMAccountName.</item>
/// <item><c>CORP\alice</c> — the down-level logon name.</item>
/// <item><c>alice@CORP</c> — the NetBIOS domain after the @, which is not something AD itself
/// issues but is a shape people type often enough to be worth understanding.</item>
/// <item><c>alice@corp.example.com</c> — the user principal name.</item>
/// </list>
///
/// Only the last of these is a UPN as far as the directory is concerned, and that distinction is
/// the reason this type keeps <see cref="UpnSuffix"/> rather than just a domain: AD stores the
/// UPN in its own attribute, and a user's UPN prefix is not obliged to equal their
/// sAMAccountName. Searching the right attribute is what makes both spellings find the same
/// account instead of one of them finding nothing or, worse, somebody else.
/// </summary>
public sealed record LoginName
{
    /// <summary>
    /// Generous next to <see cref="UsernamePolicy.MaxLength"/> because the qualified forms carry
    /// a domain as well, but still bounded: anything longer is not a login name.
    /// </summary>
    public const int MaxLength = 256;

    private LoginName(string account, string? upnSuffix)
    {
        Account = account;
        UpnSuffix = upnSuffix;
    }

    /// <summary>The account name, normalised. Never carries a domain.</summary>
    public string Account { get; }

    /// <summary>
    /// Set only when the name was typed as a user principal name, in which case the directory
    /// should be searched on userPrincipalName rather than sAMAccountName.
    /// </summary>
    public string? UpnSuffix { get; }

    /// <summary>The full user principal name, when one can be formed.</summary>
    public string? ToUpn(string? defaultSuffix = null)
    {
        var suffix = UpnSuffix ?? (string.IsNullOrWhiteSpace(defaultSuffix) ? null : defaultSuffix.Trim());
        return suffix is null ? null : $"{Account}@{suffix}";
    }

    /// <summary>
    /// Parses one of the accepted spellings. A qualified name whose domain is not one of
    /// <paramref name="domains"/> is rejected rather than having its domain ignored, so a name
    /// belonging to some other directory cannot resolve to an account in this one.
    /// </summary>
    public static bool TryParse(
        string? raw,
        DirectoryDomains domains,
        [NotNullWhen(true)] out LoginName? login)
    {
        login = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var value = raw.Trim();

        if (value.Length > MaxLength)
        {
            return false;
        }

        string account;
        string? domain = null;
        var typedAsUpn = false;

        var backslash = value.IndexOf('\\');

        if (backslash >= 0)
        {
            // A second backslash means this is not a shape we understand. Taking the first and
            // letting the rest through would hand the account part a character that
            // UsernamePolicy exists to keep out.
            if (value.IndexOf('\\', backslash + 1) >= 0)
            {
                return false;
            }

            domain = value[..backslash];
            account = value[(backslash + 1)..];
        }
        else
        {
            // Split on the last @: the suffix is the part the directory matches on, and
            // UsernamePolicy will reject anything left in the account part that should not be
            // there, including a second @.
            var at = value.LastIndexOf('@');

            if (at >= 0)
            {
                account = value[..at];
                domain = value[(at + 1)..];
                typedAsUpn = true;
            }
            else
            {
                account = value;
            }
        }

        if (!UsernamePolicy.IsValid(account))
        {
            return false;
        }

        var normalised = UsernamePolicy.Normalise(account);

        if (domain is null)
        {
            login = new LoginName(normalised, null);
            return true;
        }

        // CORP\alice and alice@corp.example.com name the same account, but only the second is a
        // UPN. The first is matched on sAMAccountName, so the suffix is dropped once it has
        // been recognised as ours.
        if (typedAsUpn && domains.CanonicalUpnSuffix(domain) is { } suffix)
        {
            login = new LoginName(normalised, suffix);
            return true;
        }

        if (domains.IsNetBiosName(domain) || (!typedAsUpn && domains.IsUpnSuffix(domain)))
        {
            login = new LoginName(normalised, null);
            return true;
        }

        return false;
    }
}
