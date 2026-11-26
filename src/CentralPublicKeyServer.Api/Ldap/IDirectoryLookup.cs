namespace CentralPublicKeyServer.Api.Ldap;

public enum DirectoryLookupStatus
{
    /// <summary>The directory answered and holds no account under that name.</summary>
    NotFound,

    /// <summary>The directory answered and the name belongs to an account.</summary>
    Found,

    /// <summary>No lookup account is configured, so the directory cannot be asked.</summary>
    NotConfigured,

    /// <summary>The directory could not be reached or refused the lookup.</summary>
    Unavailable,
}

/// <param name="AccountName">The directory's own spelling of the name, when one was found.</param>
public sealed record DirectoryAccountResult(DirectoryLookupStatus Status, string? AccountName = null)
{
    public static DirectoryAccountResult NotFound { get; } = new(DirectoryLookupStatus.NotFound);

    public static DirectoryAccountResult NotConfigured { get; } = new(DirectoryLookupStatus.NotConfigured);

    public static DirectoryAccountResult Unavailable { get; } = new(DirectoryLookupStatus.Unavailable);

    public static DirectoryAccountResult Found(string accountName) =>
        new(DirectoryLookupStatus.Found, accountName);
}

/// <summary>
/// Asks the directory whether a name already belongs to somebody, without a password and so
/// without anybody signing in.
///
/// This exists for aliases. The application only has a row for an account once its owner has
/// signed in at least once, so the local tables say nothing about the thousands of accounts in
/// the directory that have not. An alias taking one of those names would publish one person's
/// keys at another person's address, and nobody would notice until the real owner signed in and
/// found their own page occupied.
/// </summary>
public interface IDirectoryLookup
{
    Task<DirectoryAccountResult> FindAccountAsync(string accountName, CancellationToken cancellationToken);
}
